# RFC 0001: Alex Core & Monorepo Plugins Architecture (*Corpo Leve*)

- **Status:** Implemented on `dev` (`2026-12-07`, PRs #22–#29) — Core (`8.7 MiB`) + all 6 official plugins (`mcp`, `sandbox`, `serve`, `bridges`, `voice`, `bench`) + unified `~/.alex/` + `X-Alex-Capabilities` aligned across Alex Harness, Arca, and Alexandria (`Alex-Bench`). Since then `workflow`, `dataguard` and `simworld` joined them, so releases contain nine plugins. A tenth, `vault`, is official but not released yet.
- **Repository:** `automagik-si/alex` (`dev`)
- **Philosophy:** Small, substrate-agnostic Rust Core (`~19k LOC`, ~8–10 MiB static binary) + monorepo `plugins/` + **progressive / partial disclosure everywhere** (`--help`, `.alex/tasks/*.md`, MCP v2 tools, auto-unlockable plugins). Delete only code with zero remaining purpose.

---

## 1. The 3-Axis Alex Topology (1 Laptop → Millions of Alexes)

Every Alex deployment collapses onto **3 orthogonal axes**. Alex Core is 100% blind to substrate — the same static binary runs bare on a laptop, inside a local microVM, or across millions of simultaneous Arca instances.

| Axis | Modes | Semantics |
|---|---|---|
| **1. Lifecycle** | **Disposable ("Meeseeks")**<br>**Permanent ("Living Box")** | *Meeseeks*: single purpose → execute → return artifact → *poof* (CLI one-shot, parallel `task` workers, CI, TB4/Harbor, serverless jobs).<br>*Living Box*: persistent identity, memory, skills & self-repo growing in a portable Box that exports/imports cleanly across laptop ↔ Arca self-hosted ↔ Arca Cloud. |
| **2. Topology** | **Solo (1:1)**<br>**Coworker (1:Many)**<br>**Fractal CX (Parent → Isolated 1:1s)** | *Solo*: personal agent.<br>*Coworker*: one persona + shared memory serving many humans simultaneously.<br>*Fractal CX*: cloned from a seed Alex, dedicated to **one human**, hermetically sealed from every other human and the external world. |
| **3. Substrate** | **Local Host**<br>**Local Sandbox (`plugins/sandbox`)**<br>**Arca (Self-Hosted / Cloud / Serverless)** | *Local Host*: 0ms bare metal.<br>*Local Sandbox*: 0ms OS guardrails **or** full Arca-compatible microVM.<br>*Arca*: Firecracker v1.18.0 microVMs + Incus host orchestration, tenant network projects, elastic scale. |

```mermaid
flowchart LR
    User["Human / UI / CI / Voice"] --> Core["Alex Core (~8-10 MiB static binary)<br/>Agent Loop · Inline TUI · Auth/Models · Tree --help<br/>SYSTEM.md · .alex/tasks/*.md · Unlock & Partial-Disclosure Bridge"]
    Core -->|"auto-unlock ★ (signed)"| P0["plugins/mcp<br/>rmcp 3.x · Ask-to-Pair (zero config)"]
    Core -->|"auto-unlock ★"| P1["plugins/sandbox<br/>0ms OS + Arca MicroVM"]
    Core -->|"auto-unlock ★"| P2["plugins/serve<br/>daemon · app-server · Coworker/CX"]
    Core -->|"auto-unlock ★"| P3["plugins/bridges<br/>codex · claude proxies"]
    Core -->|"auto-unlock ★"| P4["plugins/voice<br/>mic/speaker · AEC · Realtime + async task"]
    Core -->|"scientific evals"| P5["plugins/bench<br/>unified Alex-Bench + Harbor"]
    P2 <--> DSH["plugins/alex-harness-dsh<br/>Automagik / DSH UI"]
    P1 <-->|"Portable Box export/import"| Arca["Arca (Self-Hosted / Cloud / Serverless)"]
```

---

## 2. Unified State Directory (`~/.alex/`)

Collapse the 4 scattered paths (`~/.config/alex/`, `~/.alex-harness/`, `~/.local/share/alex/`, `~/.local/share/alex-harness/`) into **one home**:

```text
~/.alex/
  credentials.json       # mode 0600 (silent fallback read of ~/.config/alex/credentials.json)
  config.json            # default model, base_url, preferences
  SYSTEM.md              # optional user-global persona/system prompt override
  tasks/<name>.md        # flat plain-Markdown global task plugins (zero folders/frontmatter)
  plugins/
    alex-<name>          # unlocked executable capability plugins (verified SHA-256 + Ed25519)
    registry.json        # cached official catalog + trust metadata
  cache/
    mcp-catalog.json     # SEP-2549 TTL / revision-keyed MCP tool schemas (lazy spawn)
    models.json          # cached GET /v1/models enrichment
  sessions/<cwd-hash>/   # JSONL transcripts + EconomicsLedger + Task Bench receipts
  telemetry/             # anonymized opt-in metrics
  runtime/               # mode 0700 sockets, bearer tokens, PID files
  boxes/                 # local Living Box state & exported Arca bundles (owned by plugins/sandbox)
```

- All existing overrides (`ALEX_HOME`, `ALEX_CONFIG_DIR`, `ALEX_DATA_DIR`, `ALEX_SESSIONS_DIR`, `ALEX_TASKS_DIR`, `ALEX_RUNTIME_DIR`) remain supported.
- On read, Core silently falls back to `~/.config/alex/credentials.json` (and `~/.config/alex/config.json`) if `~/.alex/...` does not exist yet; on write (`alex login`), writes to `~/.alex/credentials.json` (`0600`).
- **Arca Secret Hygiene Invariant:** Inside Arca workspaces (`AUTOMAGIK_HOME=/data`, `AUTOMAGIK_GATE_CLOUD_WORKSPACE`), secrets live strictly in read-only tmpfs `/run/arca-secrets/*` (`0400`). Alex Core reads them ephemerally in memory and **never** persists them into `/data` / `~/.alex/credentials.json`, keeping exported Living Box `/data` volumes 100% secret-free.

---

## 3. `SYSTEM.md`, `AGENTS.md`, and KV-Prefix Invariants

### 3.1 Model- & Benchmark-Agnostic Core Prompt Hierarchy
1. **System prompt (`message[0]`) resolution order:**
   1. Explicit CLI `--system <TEXT>` or `--system-file <PATH>`
   2. Project override `<cwd>/.alex/SYSTEM.md` *(blocked when `ALEX_POLICY_LOCKED=1`)*
   3. User / Box global `~/.alex/SYSTEM.md` *(how Permanent Living Boxes, Coworkers, and Fractal CX seeds define their identity)*
   4. Embedded Core default — **model-agnostic** (*"You are Alex, an Automagik-native engineering agent."*), with generic `--visual-qc` / `--check-cmd` / lossless PNG `view_image` + `zoom_image` rules (zero model-brand or Three.js / `realism-bench` hardcoding; project-specific shader rules live in `.alex/tasks/*.md` or `.alex/SYSTEM.md`).
2. **Project instruction files (`<cwd>/AGENTS.md`, `CLAUDE.md`, `QWEN.md`):**
   - **Precedence:** `SYSTEM.md` defines **who Alex is and its operating invariants**; `AGENTS.md` defines **repo conventions and commands**. `AGENTS.md` never replaces `SYSTEM.md`.
   - **KV-Cache Invariant:** `AGENTS.md` stays inside `<workspace_instructions>` in the **first user message** (never mutating `message[0]`), preserving 100% byte-identical `message[0]` + tool schemas across repos in RadixAttention.
   - **Locked Policy (`ALEX_POLICY_LOCKED=1`):** Default for Fractal CX & untrusted containers — disables `<cwd>/.alex/SYSTEM.md` and untrusted `<cwd>/AGENTS.md` auto-loading fail-closed so customer-supplied files cannot hijack the agent persona.

---

## 4. Progressive Self-Driving `--help` Tree

One `--help` / `alex help [topic...]` tree navigable by concatenating words (`alex help run`, `alex help run limits`, `alex help auth`, `alex help plugins`, `alex help <plugin>`):

- **`alex --help` (~15 lines):** Core commands (`run`, `tui`, `auth`, `models`, `update`, `plugins`), everyday flags (`-m/--model`, `--fast`, `--thinking`, `--cwd`, `-p`), unlocked plugins, and topic navigation hint. Dead `alex stop` is removed from Core `--help`.
- **Self-driving partial disclosure:** Both humans and LLMs drill into only the branch they need, keeping token overhead minimal while documenting 100% of automation/benchmark flags under their leaf topics with zero breaking changes.

---

## 5. Single Canonical Model Catalog

One canonical model catalog in `alex_agentd::alex_llm`, shared by `alex-tui`, `daemon`, `codex_rpc`, and `alex models`:
- Offline baseline: the 3 canonical user tiers (`alex`, `alex-eco`, `alex-free`).
- Online enrichment: cached `GET /v1/models` from `base_url` so `llm.automagik.si` is always the live source of truth — zero stale hardcoded 12-model lists.
- Arbitrary `--model <id>` overrides continue to work verbatim.

---

## 6. Monorepo `plugins/` & Conversational Ask-to-Pair System

### 6.1 Monorepo Layout
All official plugins live in `plugins/` inside `automagik-si/alex` as separate workspace crates compiled into standalone binaries (`alex-<name>`). Alex Core has **zero Cargo dependency** on any plugin crate.

| Plugin | Binary / Package | Purpose |
|---|---|---|
| `plugins/mcp/` | `alex-mcp` | Zero-config **Ask-to-Pair** external tool/service connector powered by `rmcp 3.x` (MCP v2) + KV-preserving partial tool disclosure (`tool_search` / `tool_call`). Humans never hand-edit MCP JSON — just ask Alex to pair any tool. |
| `plugins/sandbox/` | `alex-sandbox` | Tier 1: 0ms OS guardrails (Landlock/Bubblewrap, Seatbelt). Tier 2: Arca-compatible microVM Living Box (`export`/`import`). |
| `plugins/serve/` | `alex-serve` | Persistent `daemon` & `app-server` (HTTP/WS/UDS `/v1/*`, observer, Coworker & Fractal CX multi-session hosting). |
| `plugins/bridges/` | `alex-bridges` | Local proxies for official external CLIs (`alex codex`, `alex claude`). |
| `plugins/voice/` | `alex-voice` | Vital live audio capability: mic/speaker (`cpal`/CoreAudio VPIO), AEC, VAD, OpenAI/Gemini Realtime + **non-blocking Core `task` delegation**. |
| `plugins/bench/` | `alex-bench` | Unified `Alex-Bench` scientific runner (`eval.rs` + voice-bench timeline science + Harbor/TB4 bridge). |
| `plugins/alex-harness-dsh/` | `@automagik/alex-harness-dsh` | Automagik / DSH UI plugin. |

### 6.2 Voice → Async Disposable `task` Unification (Retiring `crates/alex-tasks`)
- `crates/alex-tasks` (`1,282 LOC`, zero callers) is deleted in Phase 1.
- Live voice background requests (*"how's the weather?"*, *"check CI"*) invoke Core's **exact same disposable `task` (Meeseeks)** tool in non-blocking mode and inject the concise result back into the live voice loop ASAP, retaining idempotent `task_id` + `result_sha256` callback delivery so answers never double-speak or vanish on reconnect.

### 6.3 Intent-to-Unlock & Conversational Ask-to-Pair UX
1. **Official Automagik plugins (Ed25519-signed `SHA256SUMS.sig`, matching Arca's signing model):**
   - Triggered naturally via `unlock_plugin(name, reason)` or directly via CLI (`alex voice`, `alex claude`, `alex sandbox`, `alex daemon`, `alex mcp`).
   - **Auto-unlocks silently** in interactive mode, verifies Ed25519 + SHA-256 into `~/.alex/plugins/alex-<name>`, displays `★ Ability unlocked: <name>`, and runs immediately.
2. **Zero-Config Ask-to-Pair for External Tools / MCP:**
   - Users never hand-edit JSON to configure an MCP server — they ask Alex (*"pair Linear"*, *"connect my GitHub"*, *"use the MCP at https://..."*, *"unpair Slack"*).
   - Core silently unlocks `plugins/mcp/` (`alex-mcp`), which resolves the connector, walks through pairing/auth conversationally (`[Y/n]` confirm for third-party servers, mode-`0600` credentials or `/run/arca-secrets/*`), caches schemas, displays `★ Paired: <name> (<N> tools ready)`, and completes the request in the same turn.
3. **Locked Deployments (`ALEX_PLUGINS_LOCKED=1`):** Fail-closed in Fractal CX and locked Arca/CI containers — only pre-baked plugins and pairings may run.
4. **Release Packaging (`.github/workflows/release.yml`):** Core tarballs ship **only** `alex`. Official plugins ship as separate signed artifacts + `plugins-manifest.json` + `SHA256SUMS.sig`.

---

## 7. `plugins/mcp/` (`rmcp 3.x`) & KV-Preserving Partial Tool Disclosure

Grounded in `openai/codex` (`codex-rs/tools/src/{tool_search,tool_discovery,mcp_tool,request_plugin_install}.rs`, `codex-rs/codex-mcp/src/tool_catalog_cache.rs`) and `modelcontextprotocol/rust-sdk` (`rmcp 3.x`, spec `2026-07-28`):

- **Zero `rmcp` bloat in Core:** `rmcp 3.x` lives strictly inside `plugins/mcp/` (`alex-mcp`) with minimal features (`client`, `transport-child-process`, `transport-streamable-http-client-reqwest`) — zero `axum`, `rusty_v8`, `keyring`, or enterprise OAuth sprawl (~500 LOC).
- **MCP v2 / 2026-07-28 protocol advantages:**
  - **SEP-2575 Stateless MCP:** Stateless discovery & calls across millions of serverless Meeseeks / Fractal CX instances without stateful SSE connections.
  - **SEP-2243 Streamable HTTP routing headers (`Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`):** Zero-body-parse gateway routing.
  - **SEP-2549 Client Response Caching (`ttlMs`, `cacheScope`) + `tool_list_revision`:** Cached in `~/.alex/cache/mcp-catalog.json` for zero-spawn search until first `tool_call`.
  - **SEP-2663 Tasks Extension + MRTR:** Clean mapping to async `task` and conversational pairing/elicitation.
- **How Alex avoids 4 known Codex pitfalls:**
  1. **Zero RadixAttention KV Thrash:** Core's top-level `tools[]` array is **100% static forever** (Core tools + 3 tiny meta-tools: `unlock_plugin`, `tool_search`, `tool_call`). Turn-1 user context includes only a ~150-token `<available_capabilities>` index. `tool_search(query, limit=5)` returns compact JSON schemas (capped at `1,000 B` description / `4,096 B` schema) strictly as an **append-only tool result** at the tail — zero prefix mutation, preserving 98%+ KV hit rate.
  2. **Delimiter-Aware Search:** Tokenizes on `_`, `-`, `.`, `/`, `::`, and `camelCase` plus exact canonical & prefix match (eliminating underscore-atom false negatives on names like `mcp__github__create_issue`).
  3. **No Silent Empty Exits (`codex#24536`):** Zero-hit searches always return matching server namespaces, closest candidates, or pairing suggestions so smaller/eco models recover cleanly in 1 turn.
  4. **Zero Leaked Subprocesses:** Stdio MCP servers run under process-group isolation (`setsid` + `PR_SET_PDEATHSIG` + `Drop` `killpg`) with lazy spawn.

---

## 8. Two-Tier `plugins/sandbox/` & Arca Portable Living Box Contract

Aligned directly with `automagik-si/arca`:

- **Tier 1 — Fast Local OS Guardrails (0ms overhead, directly in `alex-sandbox`):**
  - Linux: Landlock + Bubblewrap (`bwrap`); macOS: Seatbelt (`sandbox-exec`).
  - Read/write strictly inside `<cwd>` + `/tmp`, read-only system libs, block `~/.ssh` / `~/.aws` / `~/.alex/credentials.json`, optional `--no-net`.
- **Tier 2 — Portable Living Box (True Kernel-Isolated MicroVM):**
  - Retires legacy `rth-core` / `microsandbox 0.7.8` (`crates/alex-harness/src/vm.rs`) and `crates/alex-deploy` once replaced.
  - **Immutable Code + Writable `/data` Split:** Matches Arca's strict split of (a) immutable signed rootfs (OCI pinned by `@sha256:...` with Cosign SLSA provenance, or Firecracker read-only `ext4` + `vmlinux-6.18` + `install.json`) and (b) separate writable `/data` volume (`AUTOMAGIK_HOME=/data`, `AUTOMAGIK_WORKSPACE=/data/workspace`).
  - **1:1 Portable Bundle Format (`alex sandbox export` / `import`):**
    ```text
    { manifest.json (pinned OCI ref@sha256 + schema_version), data.tar.zst (or sparse ext4 /data image), sha256 }
    ```
    Maps 1:1 onto Arca's `workspace_import`, `snapshot_create`/`snapshot_list`, `tenant_image_import`, and `crates/arca-fc-migrate` (`instance_move_plan`) for lossless laptop ↔ Arca self-hosted ↔ Arca Cloud round-trips.
  - **Runtime Drivers:**
    - **Linux:** Delegates to Arca's standardized **Firecracker v1.18.0** (`jailer` + `arca-fc-helper` + static `arca-fc-agent` over `vsock`, golden memory snapshot restore) locally, or remote Arca node via `arca link`/MCP.
    - **macOS:** Local **Apple `Virtualization.framework` (`vfkit`/`libkrun`)** mounting the exact same `/data` bundle format, or remote Arca MCP.
- **Arca-Hosted Hardening:** Arca Firecracker workspaces inject `AUTOMAGIK_GATE_IMAGE=1`, `AUTOMAGIK_MULTIUSER=0`, `AUTOMAGIK_HOME=/data`, `AUTOMAGIK_WORKSPACE=/data/workspace`, `AUTOMAGIK_GATE_CLOUD_WORKSPACE=<ws-id>`, `AUTOMAGIK_LLM_GATEWAY_URL`, systemd `ProtectSystem=strict` / `ReadWritePaths=/data` / `PrivateTmp=yes` / `PrivatePIDs=yes`, host `nftables`/Incus tenant ACLs, and secrets strictly in tmpfs `/run/arca-secrets/*` (`0400`). Fractal CX / locked Meeseeks service templates explicitly set `ALEX_PLUGINS_LOCKED=1` + `ALEX_POLICY_LOCKED=1`.

---

## 9. Unified `Alex-Bench` (`plugins/bench/`)

Aligned directly with `automagik-si/alexandria` (`bench_receipt_v1`, `schema_version: "2.0"`):

- **Decoupled from Core end-user releases (Phase 1):** `.github/workflows/release.yml` stops shipping `alex-bench` and `alex-agentd` inside end-user `alex` tarballs; `plugins/bench/` ships strictly as an optional dev/eval binary.
- **Same Science, 5 Unified Test Types:** `test_type` ∈ `{ eval_http, harbor_tb4, voice_realtime, realism_mark, unfold_skills }` + `scorer_id` + `scorer_version` + `spec_sha256`:
  - **Pillar I:** Realism Mark v2.0 (`realism_mark`).
  - **Pillar II:** Unfold & Real-Time Voice/Agent Skills (`unfold_skills` unified with `voice_realtime` duplex turn-taking & barge-in contracts).
  - **Pillar III:** Artificial Analysis v5.0.2 + Reproducible Open AA-Mirror (`eval_http`) + Agentic Terminal/SWE (`harbor_tb4`).
  - **Dedicated Regional Pillars (`0.0` global weight):** `Alex-Bench PT-BR` (`alex-bench-ptbr-spec.json`, SHA-256 `05c9ae0a755a...`).
- **Surgical Keep vs. Retire inside `crates/alex-bench` (`6,326 LOC`):**
  - **KEEP & UNIFY (`~4,942 LOC` → `plugins/bench/`):** `eval.rs` (`1,057`, `alex-bench.eval-http`), pure deterministic voice & protocol contract core (`fixture.rs`, `registry.rs`, `timeline.rs`, `scorer.rs`, `audio.rs`, `stats.rs`, `results.rs` — `~3,097 LOC`, zero VM/network deps, renamed to `alex-bench.text-contract` & `alex-bench.audio-contract` with non-compensable Critical Vetoes `no_audio_after_terminal`, `flush_effective`, `cancel_effective`, `no_foreign_output`), and `runner.rs` (`788`, decoupled from `rth-agentd` to target live `alex`/Arca endpoints).
  - **RETIRE (`720 LOC` legacy `rth` microVM glue):** `vm.rs` (`83`), `run.rs` (`464`), `contained.rs` (`173`).
- **Cross-Cutting Canonical Receipt Requirements:** Immutable `routing_mode` & `alex-bench-*` pinning, weight quant / KV dtype / engine SHA / harness version, multi-run `n_runs` stats + `Wh/1M` & `$/1M`, non-compensable **Hard Critical Vetoes**, **Anti-Lobotomy Guardrail** (`<= 2.0 pp`), **Final-Answer Unslop v2** (`59d6005fa6af...`, post-`</think>`, zero word lists), and **Contamination & Privacy Fail-Closed Gate** (zero raw prompts/completions/reasoning/canaries/secrets/private IPs in public receipts; sovereign archive referenced only by 64-char `trace_sha256`).

---

## 10. Phased Execution Plan

### Phase 1 — Core *Corpo Leve* Cleanup (PR #22)
- Commit `docs/rfcs/0001-core-and-plugins.md`.
- Unify `~/.alex/` (silent fallback read of `~/.config/alex/credentials.json` + all `ALEX_*` env overrides).
- Progressive `--help` / `alex help [topic...]` tree (remove dead `alex stop` from default `--help`).
- Single canonical model catalog in `alex_llm` (3 tiers offline, live-enriched from `GET /v1/models`).
- `SYSTEM.md` override hierarchy + de-hardcoded `prompt.rs` + `AGENTS.md` / `ALEX_POLICY_LOCKED=1` rules.
- Delete `crates/alex-tasks` (`-1,282 LOC`).
- Feature-gate ~10k LOC voice/host stack behind `--features voice` (extracting the 15-line bearer token helper used by `daemon.rs`).
- Split ~2,400 LOC inline tests out of `agent_loop.rs` & `tools.rs` into companion `tests.rs` files.
- Sync `README.md` & `benchmarks/harbor/README.md`, and slim `.github/workflows/release.yml` to ship only `alex` in Core tarballs.

### Phase 2 — Plugin Runtime & `plugins/mcp/` (`rmcp 3.x` Ask-to-Pair) (PR #23)
- `~/.alex/plugins/` loader, `alex <plugin>` direct exec passthrough, Ed25519 `SHA256SUMS.sig` verification, silent auto-unlock (`★`), `[Y/n]` third-party confirm, `ALEX_PLUGINS_LOCKED=1`, static meta-tool bridge (`unlock_plugin` / `tool_search` / `tool_call`).
- `plugins/mcp/` (`alex-mcp`): zero-config conversational Ask-to-Pair powered by `rmcp 3.x` with KV-preserving partial disclosure.

### Phase 3 — Monorepo `plugins/` Crate Extractions (PRs #24–#27)
1. **PR #24:** Extract `plugins/serve/` (`daemon` + `app-server`) and `plugins/bridges/` (`codex` + `claude`).
2. **PR #25:** Extract `plugins/voice/` (audio/AEC/VPIO + Realtime + async disposable `task` callbacks).
3. **PR #26:** Ship `plugins/sandbox/` (Tier 1 OS guardrails + Tier 2 Arca Firecracker / Apple Virtualization Living Box `export`/`import`, retiring `legacy-microvm` & `crates/alex-deploy`).
4. **PR #27:** Unify `plugins/bench/` (`eval.rs` + modernized `voice_realtime` contract core aligned with Alexandria `bench_receipt_v1` v2.0).
