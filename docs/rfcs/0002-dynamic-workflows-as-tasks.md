# RFC 0002: Dynamic Workflows-as-Tasks & Benchmark-Gated MIT Orchestration

- **Status:** Draft — Pending Owner Review & Per-Proposal A/B Benchmark Approval (`2026-12-08`)
- **Repository:** `automagik-si/alex` (`dev@b3b3444`)
- **Builds On:** [RFC 0001: Alex Core & Monorepo Plugins Architecture](./0001-core-and-plugins.md)
- **External Primary Sources Audited:** `PrimeIntellect-ai/prime-agent@975d70dd` (MIT License), Genie 6-primitive dynamic workflow catalog (`.claude/workflows/*.js`)
- **Non-Negotiable Rule:** **Every single proposal in this RFC is strictly benchmark-gated.** Nothing merges onto `dev` without a controlled before/after A/B receipt (`origin/dev` vs feature branch, same pinned model, `k >= 3` seeds) proving measurable improvement on its primary metric with zero regression on guardrails (`<= 11.0 MiB` static musl Core binary, Radix KV prefix hit, `$/solved`, `Wh/solved`).

---

## 1. The `alex` `task` / Subagent Philosophy (Shipped Baseline on `dev`)

Before extending `alex`'s orchestration surface, this section documents the exact `task` philosophy already implemented across `crates/alex-harness/src/{agent_loop,task_types,session_log}.rs` and `crates/alex-agentd/src/alex_llm.rs`:

1. **Disposable Single-Window "Meeseeks" Workers (`task` tool):**
   - Every delegated `task` exists for one scoped objective, runs inside a **single context window** (`48K` soft wrap-up notice, `64K` hard ceiling — **zero compaction**), returns a concise structured report (outcome, files read/modified, verification results, blockers), and terminates cleanly.
   - Long-horizon continuity stays in the parent orchestrator (`131K–262K`, Stage-2 compaction with `T ≈ 0.23W` verbatim tail); workers stay cheap, fast, and bounded.
2. **Preflight-Validated Batches (Zero Leaked Workers):**
   - `execute_task_tool_with_caps` validates the entire `tasks[]` array (unique IDs, valid `task_type`, non-empty `objective`, clamped `max_turns`) **before** spawning worker #1.
   - `read_only: true` fails closed inside `ToolContext::execute` on every mutating or side-effect tool (`write`, `edit`, `bash`, `bash_input`, `unlock_plugin`, `tool_call`).
3. **Zero-Ceremony Markdown Task Types (`task_types.rs`):**
   - Plain Markdown files in `~/.alex/tasks/<name>.md` (or `ALEX_TASKS_DIR`) and `<workspace>/.alex/tasks/<name>.md` (highest priority), plus built-in `standard`.
   - Filename stem = `task_type`, first non-empty line = summary — zero folders per type, zero YAML frontmatter.
4. **Radix KV Prefix Invariant (`K9` + `P1-2`):**
   - Parent and all workers share **100% byte-identical system prompt `H_0` and declared tool schemas** (`shared_tool_schema = true`; runtime execution still guards nested `task` calls).
   - Available task types are indexed in the parent's initial user message (`<available_task_types>`); the chosen Markdown task prompt rides in the worker's user-message tail (`<task_type>`), holding `98–99%+` RadixAttention cache sharing across parent and workers.
5. **Tier-Honest Model Routing, Backpressure & Economics:**
   - `resolve_worker_model` maps `alex` → `alex-swarm`, keeps `alex-eco` → `alex-eco` (never silently upgrades), keeps `alex-free` → `alex-free` (never silently bills), and preserves explicit/benchmark models verbatim.
   - Concurrency defaults to silicon-derived caps (`4` standard, `6` `--fast`, `2` `alex-free`) and dynamically honors gateway `X-Alex-Recommended-Workers` backpressure.
   - Every worker emits a privacy-scrubbed `TaskBenchRecord` (`wall_ms`, `turns`, `kv_hit_pct`, `peak_ctx_tokens`, `cost_usd`, `energy_wh`, `ok`, `exit_reason`, `mutated_workspace`) aggregated directly into the parent's `EconomicsLedger`.

**Core Design Principle for RFC 0002:** Dynamic workflows and multi-agent coordination MUST **extend this single `task` abstraction**, never introduce a second competing orchestration surface or bloat Alex Core.

---

## 2. Proposal 1 — Dynamic Semi-Deterministic Workflows Spawned as `task`s

### 2.1 Motivation & Scope
Ad-hoc LLM prompting is unreliable at enforcing structural invariants across multi-step work (quorum gates, bounded repair loops `maxRepairs <= 3`, schema-validated fan-out/fan-in, deterministic aggregation). Conversely, rigid static TOML state machines (`pa-factory`) and heavy persistent CPython RLM REPLs (`prime-agent-runtime`, ~750 KB) add schema ceremony or unsandboxed runtime bloat.

Instead, `alex` adopts the proven **6-primitive semi-deterministic JS workflow dialect** already validated across 12 production Genie workflows (`brainstorm.js`, `council.js`, `docs-audit.js`, `evidence-gate.js`, `observability-review.js`, `pm-ledger-verify.js`, `research-sweep.js`, `skill-audit-sweep.js`, `skill-intake.js`, `test-simplify.js`, `wish.js`, `workfly.js`), unified directly under the `task` tool.

### 2.2 The 6-Primitive Dialect & Catalog Contract
A dynamic workflow is a single `.js` module discovered from:
1. `<workspace>/.alex/workflows/<name>.js` (and compatibility lookup `<workspace>/.claude/workflows/<name>.js`)
2. `~/.alex/workflows/<name>.js` (and compatibility lookup `~/.claude/workflows/<name>.js`)

**Catalog Collision Invariant (Fail-Closed):**
- If two roots define the same `<name>.js` with **byte-identical SHA-256**, deduplicate silently.
- If two roots define the same `<name>.js` with **divergent bytes**, fail closed with an explicit collision diagnostic naming both paths — never silently guess which script runs.

**Static Metadata Extraction (Zero Evaluation at Discovery):**
- Each workflow declares a pure literal `export const meta = { name, description, whenToUse, phases }`.
- Discovery parses `meta` statically (never executes JS) and indexes available workflows in the parent's initial user message (`<available_workflows>` alongside `<available_task_types>` — preserving 100% immutable `H_0`!).

**Minimal 6-Primitive Runtime API:**
1. `args` — deeply frozen structured input object passed by the caller (never mutated mid-run).
2. `agent(prompt, { label, phase, schema?, model?, effort?, readOnly?, maxTurns? })` — spawns an isolated `alex` `task` worker via Core's `run_loop` and returns JSON validated against `schema` when supplied (borrowing typed output `Contract` checking without static TOML).
3. `parallel([fn, ...], { maxConcurrency?, waitAny? })` — concurrent fan-out honoring Core's backpressure semaphore (`waitAny: true` leverages Proposal 3's Tokio `Notify` race barrier).
4. `pipeline([fn, ...])` — deterministic sequential composition.
5. `phase(name)` & `log(msg)` — structured phase/progress events written to the run journal and TUI/JSONL session log.
6. `export default async function(ctx) { ... }` — returns a structured result object.

### 2.3 Five Non-Negotiable Workflow Invariants
1. **Zero Parent Context Tax:** The `.js` workflow source code NEVER enters the parent LLM's prompt (`0` tokens).
2. **Deterministic Control, Probabilistic Leaves:** Quorum checks, retry caps (`maxRepairs <= 3`), schema validation, and final report assembly run in deterministic JS; only leaf judgments invoke `agent(...)`.
3. **Full Disk Journal + Bounded Projection:** Full workflow JSON output + per-step traces persist to `<sessions_root>/<cwd>/<run_id>/workflows/<task_id>.json`; the parent `task` tool result receives a bounded projection (`<= 20 KiB`) plus the journal file path so synthesis is never silently truncated.
4. **Front-Door Separation:** Any step requiring interactive human input stays in the parent orchestrator; spawned workflow tasks execute autonomously to completion or structured `blocked` return.
5. **Unified `task` Surface:** Workflows are spawned through the existing `task` tool via `workflow: "<name>"` + optional `args: { ... }` (zero new top-level tool schema required).

### 2.4 Runtime Hosting Options (Benchmarked Before Choosing)
```mermaid
flowchart LR
    Parent["Alex Parent Loop<br/>(0 workflow script tokens)"] -->|"task(workflow, args)"| Dispatch["Task Dispatcher<br/>(preflight + journal)"]
    Dispatch -->|"Option A (Preferred): JSON-RPC stdio<br/>plugins/workflow (0 B Core bloat)"| Runner["Workflow JS Runner<br/>(6 primitives + schema check)"]
    Runner -->|"agent(prompt, opts)"| Worker["Alex Disposable Task Worker<br/>(KV-warm H0, single window)"]
    Worker -->|"JSON result + TaskBenchRecord"| Runner
    Runner -->|"<=20 KiB projection + journal path"| Parent
```

- **Option A (Preferred — *Corpo Leve* Plugin `plugins/workflow`):** Out-of-process auto-unlockable signed plugin (or `bun`/`node` stdio JSON-RPC runner) delegating `agent(...)` RPCs back to Alex Core. **Zero bytes added to Alex Core (`~9.0 MiB`, well under `11.0 MiB` cap)** and zero embedded JS-engine CVE surface inside Core.
- **Option B (Optional Cargo Feature `--features workflow-js`):** Embedded `rquickjs` / QuickJS-NG inside Core — ONLY eligible if Option A's cold-start latency materially degrades wall-clock benchmarks AND static musl binary remains strictly `<= 11.0 MiB`.

---

## 3. Audit of `PrimeIntellect-ai/prime-agent@975d70dd` (MIT)

### 3.1 Explicitly Rejected (Do Not Port)
| Component | Reason to Skip |
|---|---|
| `prime-agent-runtime` (~750 KB Python RLM REPL) | Breaks single-binary *Corpo Leve* architecture, introduces unsandboxed persistent CPython lifecycle/security risk, and degrades tool accuracy on models not RL-trained as Python-REPL policies. |
| `pa-daemon` (100+ files) | Overweight multi-process daemon architecture; `plugins/serve` already covers daemon/app-server needs cleanly. |
| Rigid static `pa-factory` TOML state machines | Replaced by dynamic JS workflows (Proposal 1); borrow **only** typed JSON `Contract` output validation on `agent(..., { schema })`. |

### 3.2 Proposals 2–5 (Lean MIT Rust Patterns — Strictly Benchmark-Gated)

#### Proposal 2 — Tree-Scoped Shared Swarm Board (`swarm_board.rs`, `PR #4459`)
- **Mechanics (~400 LOC pure Rust, zero DB/daemon):** One JSON file per task tree (`<run-dir>/swarm-board.json`) guarded by an exclusive `LockDir` + atomic temp-file rename. Depth-0 independent runs remain hermetically isolated.
- **6 Operations:**
  - `post(topic, message, key?)` — keyed upsert with fresh monotonic `seq` (capped at 2,000 entries).
  - `read(since_seq?, topic?, limit <= 500)` — incremental cursor read (pull-only by default, zero automatic prefix-poisoning injection!).
  - `claim(resource, ttl_s)` / `release(resource)` — expiring leases auto-evicted before every claim (zero leaked locks if a worker crashes or hits `worker_window_exhausted`).
  - `vote(proposal, choice)` / `tally(proposal)` — one vote per task ID per proposal.
- **Role in Alex:** Directly implements Lab Job 39's `AMP-1` Shared Cognitive Layer for parallel `task` batches and multi-agent workflow phases (file claims, verified negative results `"tried X, failed because Y"`, consensus tallies) without mutating any session's KV prefix.

#### Proposal 3 — Multi-Model `task` Routing, Zero-Polling `wait_any` Fan-In & Dual-Band Caps (`PR #4458`)
- **Charter-Honest Per-Task Model & Effort Resolution:** Allow optional per-task `model` and `thinking` overrides on `task` items (and `agent(...)` inside workflows), resolved strictly against live authenticated catalog models (`canonical_model_catalog`) with effort clamping to supported levels. **Hard Charter Guard:** `alex-free` and `alex-eco` sessions fail closed if a task attempts to silently upgrade to a paid/higher-cost tier without explicit user override.
- **Zero-Polling `wait_any: true` Barrier:** Park batched workers on a shared `tokio::sync::Notify` barrier (`watch_child_settle`), returning immediately on the first settled task — enables heterogeneous racing (e.g., fast worker + deep verifier/refuter) without busy loops or wasted wall time.
- **Dual-Band Output Caps:**
  - Roster summary previews capped at **`160` chars** (`ANSWER_PREVIEW_MAX_CHARS`) so parent context stays lean across large fan-outs.
  - Full structured per-task answer capped at **`64 KiB`** (`ANSWER_TEXT_MAX_CHARS`, overflowing cleanly to the disk journal path).

#### Proposal 4 — Loaded-Context Empty-Reply Auto-Compaction & Child Error Observability (`PR #4466`)
- **Mechanics (~60 LOC in `crates/alex-harness/src/turn_guard.rs` & `agent_loop.rs`):**
  - Raise empty-reply recovery retries from `2` → `3`.
  - When an empty reply occurs at loaded context (`>= 50%` of `effective_ctx_window` or `>= 200K` tokens), trigger **at most 1 `"empty_reply"` Stage-2 compaction** before retrying (breaking silent saturation loops where an overloaded context produces empty completions).
  - Surface `last_error` (512-char redacted cap) and `context_tokens` / `context_window` on child `task` summary rows so parent orchestrators and workflow error handlers know *why* a worker failed or exhausted its window.

#### Proposal 5 — First-Class `DecisionEngine` Contract & Deferred Post-Compaction `/refine`
- **`DecisionEngine` (`kind = "decision"`):** Define a lean single-shot typed decision trait (`DecideRequest { options, state_ref }` → calibrated probabilities + choice, `max_new_tokens = 0`) cleanly bridging Alex Core/Workflows to Spike 2 `Clef-QSA` or `hs-decide-1-flash` once Spike 2 clears its promotion gate.
- **Compaction-Triggered `/refine` (`arXiv:2605.09998`) — Explicitly Deferred Until Proposals 1–4 Clear Gates:**
  - If evaluated in Phase 2, MUST NEVER mutate immutable base `H_0` (`0.0 pp` Radix hit regression), stores versioned entries under `.alex/refinements/` with append-only `refinement_history.jsonl` + instant rollback snapshots, and must beat the baseline on multi-turn repeat-error rate without net token/cost regression.

---

## 4. Mandatory Benchmark-Before-Approval Matrix

Every proposal MUST run as an **isolated A/B experiment** (`origin/dev` baseline vs single-feature branch, identical pinned `Qwen4-35B-A3B-NVFP4` model, `k >= 3` seeds, verified via `alex bench verify-receipt`) before merge approval:

| Proposal | Benchmark Suite (`k >= 3`) | Primary Metric (Must Improve) | Mandatory Guardrails (Zero Regression) | Hard **ACCEPT** Gate | Hard **REJECT / KILL** Trigger |
|---|---|---|---|---|---|
| **P1: Dynamic Workflows-as-Tasks** (`plugins/workflow` vs embedded JS) | 6 multi-step workflows (`council`, `evidence-gate`, `docs-audit`, `research-sweep`, `test-simplify`, `workfly`) vs ad-hoc `alex` prompting | Quorum/schema completion rate (`+pp`), parent prompt tokens (`-tokens`), wall-clock time (`-s`) | Static musl Core binary `<= 11.0 MiB` (`0 B` delta for plugin), worker Radix KV hit `>= 97%`, `0` script tokens in parent prompt, `0` leaked workers | `>= +10 pp` schema/quorum pass rate OR `>= 25%` parent-token reduction at equal/higher quality, binary `<= 11.0 MiB` | Reject if binary exceeds `11.0 MiB` without plugin separation OR ad-hoc `task` prompting matches accuracy, tokens, and wall-clock |
| **P2: Tree-Scoped `swarm_board`** (6-op lock-file JSON) | Multi-file parallel SWE / TB4-20 multi-module tasks (`n >= 12` parallelizable tasks) + crash/contention stress tests | Multi-file parallel solve rate (`+pp`), duplicate-work / edit-conflict rate (`-pp`), post-compaction repeat failures (`-pp`) | Parent KV hit delta `<= 1.0 pp`, `0` lock deadlocks or leaked leases under `SIGKILL` stress, binary delta `<= 25 KiB` | `>= +3.0 pp` solve rate OR `>= -30%` edit-conflict / duplicate-read waste at `<= 1.02x` `$/solved` | Reject if solve rate & conflict rate show `<= 0 pp` gain over stateless parallel `task` workers |
| **P3: Multi-Model `task` + `wait_any` + 160B/64KiB Caps** | Heterogeneous fan-out suite (3+ parallel tasks w/ mixed fast/deep workers) + large-batch parent-context stress | Fan-in wall-clock latency on `wait_any` (`-%`), parent prompt growth per fan-out (`-tokens`), multi-model resolve rate (`+pp`) | Charter tier-honesty (`0` silent paid upgrades on `alex-free`/`alex-eco`), `$/solved` & `Wh/solved` within budget, `0` orphan tasks | `>= -20%` fan-in latency on `wait_any` races AND `>= -30%` parent roster token growth on `>= 4`-worker batches | Reject any sub-feature that fails to deliver measurable latency, context, or resolve gain |
| **P4: Loaded-Context Empty-Reply Auto-Compaction** | Deterministic replay of real `session_log.rs` high-occupancy empty-reply failures + synthetic `>= 50%` context empty-reply chaos suite | Empty-reply recovery rate (`+pp`), completion rate on high-occupancy runs (`+pp`) | `0%` false-positive compactions on normal non-empty turns, `0` KV thrash regressions on healthy TB4 tasks | `>= +15 pp` recovery on loaded-context empty-reply suite with `0%` false triggers | Reject if recovery improves `< +5 pp` or causes any spurious compaction on normal turns |
| **P5: `DecisionEngine` & Deferred `/refine`** | Spike 2 `Clef-QSA` / Unfold `memory.decide` (24/24) + multi-turn repeat-error suite (`EditStats` / `spiral_recoveries`) | Decision accuracy (`>= 97.5%`, `< 5 ms`) and repeat-error reduction (`-pp`) | **`0.0 pp`** H0 Radix prefix-cache regression, instant rollback verified | Cleared ONLY after Spike 2 promotes and `/refine` cuts repeat errors `>= 20%` with net neutral/negative tokens | Reject if lessons add prompt token tax without measurable error reduction |

---

## 5. Staged Execution Sequence (One Feature Per PR, Benchmarked Independently)

1. **Stage A (Lowest Risk, Fast Win — `~1 day`):** Benchmark & gate **Proposal 4** (loaded-context empty-reply auto-compaction + child `last_error`/`context_tokens`) — smallest code footprint (~60 LOC), immediately testable against recorded session traces.
2. **Stage B (High Leverage for Parallel `task`s — `~2 days`):** Benchmark & gate **Proposal 3** (`wait_any` Tokio `Notify` barrier + 160B/64KiB dual-band caps + Charter-honest multi-model `task` routing) and **Proposal 2** (`swarm_board.rs` 6-op lock-file board).
3. **Stage C (Flagship Unification — `~3 days`):** Prototype **Proposal 1** (`plugins/workflow` 6-primitive Genie JS runner spawned via `task`), run full A/B benchmark across the 6 workflow scenes comparing Option A (out-of-process plugin) vs Option B (if warranted), and submit the verified `bench_receipt_v1` v2.0 report for final approval.
4. **Stage D (Conditional):** Wire **Proposal 5** (`DecisionEngine` contract + optional `/refine`) only after Spike 2 (`Clef-QSA`) and Stages A–C clear their gates.

---

## 6. Open Questions for Owner Sign-Off
1. **Workflow Runtime Default:** Confirm preference for **Option A (`plugins/workflow` out-of-process runner, `0 B` Alex Core growth)** over embedding QuickJS inside Core unless benchmarks show cold-start latency matters.
2. **Compatibility Path Precedence:** Confirm loading `<cwd>/.alex/workflows/*.js` + `<cwd>/.claude/workflows/*.js` (and `~/.alex/workflows/` + `~/.claude/workflows/`) with fail-closed divergent collision detection so existing Genie workflows run immediately with zero migration friction.
3. **Direct SGLang Effort Fallback (from Lab Job 38):** Confirm whether `turn_guard` attempts 2/3 should continue stepping effort on direct SGLang (no `x-alex-kv-contract: h0-frozen/1` header yet) to rescue thinking spirals, or hold effort constant and nudge only.
