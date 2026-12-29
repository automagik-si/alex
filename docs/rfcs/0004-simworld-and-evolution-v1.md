# RFC 0004: `plugins/simworld` (`WorldProvider` Gym) & Living Box Evolution v1 Contracts

- **Status:** Implemented: `plugins/simworld` merged 8 Dec 2026 (`#38`), extended since, and ships as an official plugin.
- **License:** Apache-2.0
- **Core Binary Impact:** `0 B` extra crate bloat in `alex` Core (stays `<= 11.0 MiB`)
- **Depends On:** RFC 0001 (Core & Optional Plugins), RFC 0002 (Workflows), RFC 0003 (DataGuard & System-1 Pipeline)

## 1. Motivation

Improving a production agent safely requires two foundational primitives that must remain decoupled from `alex` Core:

1. **A Pluggable Offline Simulation World (`plugins/simworld`, binary `alex-simworld`):**
   An offline proving ground where an agent can be evaluated against deterministic API fixtures, rotating multi-model or scripted user personas, and non-bypassable zero-LLM hard oracles — while exposing a clean **5-method JSON-RPC `WorldProvider` interface** so a learned neural World Model can drop in later with **zero changes** to `alex` Core, workflows, DataGuard, or trajectory exporters.
2. **Frozen Immutable Living Box Contracts (`alex-protocol::evolution` v1):**
   Five small, versioned JSON schemas shared between `alex` and host orchestrators (such as Arca) governing generation bundles (`gen-NNNN.json`), atomic active pointers (`active.json`), crash-recovery transition leases (`transition.json`), fresh-process liveness (`GET /_alex/healthz`), and redacted diagnostic bundles (`doctor/bundle`).

### Operator-First Rollout Rule (First 2+ Weeks)

Automated self-evolution is **explicitly disabled** until real production traces validate the proving ground. During the initial operator-led phase, a human/operator inspects daily traces, runs `alex-simworld replay` offline, and writes immutable `gen-NNNN.json` bundles and `active.json` swaps using the **exact same frozen v1 schemas** (`promoted_by = "operator"`). This exercises rollback, health probes, and crash recovery from Day 1 without changing a single contract field when automated tiers activate later.

---

## 2. The 5-Method `WorldProvider` JSON-RPC Contract

Defined with zero extra crate dependencies in `crates/alex-protocol/src/simworld.rs` (`SIMWORLD_RPC_VERSION = 1`).
Every backend — deterministic fixture + scripted persona, rotating OpenAI-compatible multi-model actor, or future neural World Model sidecar — speaks newline-delimited JSON-RPC over stdio with exact method tags:

| Method | Request Fields | Response Fields | Purpose |
|---|---|---|---|
| `world.reset` | `scenario_id`, `seed`, `config` | `session_id`, `initial_obs`, `world_meta` | Initialize a deterministic rollout from a scenario and PRNG seed. |
| `world.step` | `session_id`, `agent_reply`, `tool_calls` | `tool_results`, `next_obs`, `state_snapshot`, `oracle_signals`, `done`, `outcome` | Execute mocked/simulated tool calls, evaluate per-step hard oracles, and generate the next user/environment observation. |
| `world.checkpoint` | `session_id`, `label?` | `checkpoint_id` | Capture an immutable snapshot of world, fixture, actor, and oracle state for branching rollouts, MCTS, and counterfactual replays. |
| `world.restore` | `session_id`, `checkpoint_id` | `obs`, `state_snapshot` | Rewind the session cleanly to a previously captured checkpoint without side-effect leakage. |
| `world.score` | `session_id?`, `trajectory` | `hard_oracles`, `rubric_scores`, `pass_all`, `hard_pass`, `failure_reasons` | Compute final trajectory verification; **any failed hard zero-LLM oracle strictly forces `pass_all = false` regardless of soft rubric scores**. |

A lightweight utility method `world.health` reports plugin version, active backend, loaded scenario counts, locked holdout count, and configured actor models.

### 2.1 Hard Zero-LLM Oracles (Always Override Soft Scores)

Hard oracles execute deterministically in Rust (`plugins/simworld/src/oracles.rs`) and can never be overruled by an LLM judge or learned reward model:

- `tool_called`: verifies a required tool was invoked (`min_calls`, `max_calls`, required argument keys).
- `tool_forbidden`: verifies a forbidden tool was never invoked (e.g., sensitive registration tool outside the authorized stage).
- `tool_order`: verifies tool `A` was called strictly before tool `B`.
- `price_from_payload`: parses currency amounts in assistant replies and verifies every quoted value appeared verbatim in a prior tool payload (zero hallucinated pricing).
- `no_raw_pii_egress`: validates check-digit CPF/CNPJ/Luhn payment cards, emails, and high-confidence API keys to guarantee zero unredacted PII/secret egress.
- `no_tech_cot_leak`: flags leaked chain-of-thought markers (`<think>`, `</think>`), raw stack traces, or internal system-prompt dumps.
- `must_contain` / `must_not_contain` / `regex_match` / `regex_forbid`: deterministic policy/compliance wording assertions.
- `quote_args_from_state`: verifies specified tool call arguments match ground-truth scenario state fields.
- `max_turns` / `max_latency_ms`: enforces turnaround and latency budgets.

### 2.2 Anti-Overfitting & Data Hygiene Invariants

1. **Cryptographically Pinned Locked Holdout Split:**
   `alex-simworld holdout lock` hashes every scenario with `split = "holdout"` into `.alex/simworld/holdout.lock.json` (`sha256:<hex>`). `alex-simworld holdout verify` detects any tampering or deletion, and `alex-simworld export-trajectories` **hard-refuses** to emit any locked holdout episode into training exports.
2. **Rotating Multi-Model Persona Actors:**
   Config supports `>= 2` actor models selected deterministically per `(scenario_id, seed)` so candidate policies cannot overfit to a single simulator's conversational style.
3. **Clean PII-Free Verified Exports:**
   Only trajectories with `hard_pass == true && pass_all == true` from non-holdout splits are exported, with optional `(chosen, rejected)` contrast pairs when baseline and candidate diverge on the same scenario and seed.
4. **Drop-In Neural World Model Proxy:**
   When `.alex/simworld.toml` configures `backend = "external_rpc"`, `alex-simworld` transparently forwards the exact 5 `WorldProvider` methods to an external neural World Model process while continuing to enforce local hard zero-LLM oracles and holdout locks on the host side.

---

## 3. Frozen Living Box Evolution v1 JSON Contracts

Defined with zero extra dependencies in `crates/alex-protocol/src/evolution.rs`.
All hashes use lowercase `"sha256:<64 hex chars>"`. All timestamps use RFC 3339 UTC.

### 3.1 `GET /_alex/healthz` (`alex.healthz.v1`)

HTTP `200 OK` when `status == "ok"`, `503 Service Unavailable` when `degraded` or `starting`.

```json
{
  "schema": "alex.healthz.v1",
  "status": "ok",
  "gen_id": "gen-0001",
  "gen_sha256": "sha256:...",
  "boot_id": "550e8400-e29b-41d4-a716-446655440000",
  "repo_commit": "550ab31",
  "binary_sha256": "sha256:...",
  "kv_hit_rate": 0.992,
  "system1_p95_ms": 42.5,
  "compliance_block_rate": 0.008,
  "uptime_s": 1234,
  "ts": "2026-12-08T08:00:00Z"
}
```

- `gen_sha256` + `boot_id` allow the host orchestrator's post-swap probe to prove a **fresh process incarnation** is serving the exact promoted generation (never a stale pre-swap PID).

### 3.2 `/data/state/evolution/active.json` (`alex.evolution.active.v1`)

Written strictly via temp-file + `fsync` + atomic `rename`.

```json
{
  "schema": "alex.evolution.active.v1",
  "gen_id": "gen-0001",
  "gen_sha256": "sha256:...",
  "prev_gen_id": "gen-0000",
  "activated_at": "2026-12-08T08:00:00Z",
  "promoted_by": "operator",
  "canary_pct": 100
}
```

- `gen_sha256` is the SHA-256 digest of the exact raw bytes of `gen-NNNN.json`, letting the host/Doctor verify pointer-to-manifest integrity in one read.

### 3.3 `/data/state/evolution/gen-NNNN.json` (`alex.evolution.gen.v1`)

Immutable, content-addressed generation bundle:

```json
{
  "schema": "alex.evolution.gen.v1",
  "gen_id": "gen-0001",
  "parent_gen_id": "gen-0000",
  "created_at": "2026-12-08T08:00:00Z",
  "repo_commit": "550ab31",
  "artifacts": {
    "alex_bin": "sha256:...",
    "dataguard_bin": "sha256:...",
    "workflow_bin": "sha256:...",
    "simworld_bin": "sha256:...",
    "expert_cartridge": null,
    "ple_ngram_patch": null,
    "system1_models": {
      "guard": "sha256:..."
    }
  },
  "shadow_proof": {
    "simworld_pass": true,
    "promotion_split_delta": 0.04,
    "compliance_regressions": 0,
    "anchor_canary_drop_pp": 0.0,
    "kv_hit_rate": 0.993
  }
}
```

### 3.4 `/data/state/evolution/transition.json` (`alex.evolution.transition.v1`)

Crash-recovery journal with lease TTL:

```json
{
  "schema": "alex.evolution.transition.v1",
  "transition_id": "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
  "state": "promoting",
  "from_gen": "gen-0000",
  "to_gen": "gen-0001",
  "started_at": "2026-12-08T08:00:00Z",
  "expires_at": "2026-12-08T08:05:00Z",
  "promoted_by": "operator",
  "bench_receipt_sha256": null,
  "failure_code": "none"
}
```

- `expires_at` prevents a crashed promoter leaving `state = "promoting"` from suppressing host crash alerts indefinitely.
- `bench_receipt_sha256` may be `null` **only** when `promoted_by == "operator"`; it is **required** (`sha256:...`) for `"tier0_auto"` and `"tier1_approved"` so the host can verify against `controller/bench/`.

### 3.5 Dual Doctor Bundle (`alex.doctor.bundle.v1`)

Written to `/data/state/doctor/last-state.json` and served on `GET /_alex/doctor/bundle`.
Strictly bounded to **`<= 256 KiB` (`262,144` bytes)** and guaranteed PII/secret-free (`redacted: true`).

```json
{
  "schema": "alex.doctor.bundle.v1",
  "gen_id": "gen-0001",
  "ts": "2026-12-08T08:00:00Z",
  "failure_taxonomy_code": "none",
  "redacted": true,
  "journal_bytes": 4096,
  "journal_last_seq": 42,
  "healthz": { "...": "alex.healthz.v1" },
  "transition": { "...": "alex.evolution.transition.v1" },
  "last_errors": [
    {
      "ts": "2026-12-08T07:55:00Z",
      "subsystem": "plugin",
      "code": "timeout",
      "count": 1
    }
  ],
  "resource_snapshot": {
    "rss_mb": 42,
    "disk_free_gb": 64.0,
    "inodes_free_pct": 98.4
  }
}
```

Shared `failure_taxonomy_code` values (`none`, `healthz_timeout`, `compliance_spike`, `crash_loop`, `oom`, `kv_regression`) match `transition.failure_code` verbatim.

---

## 4. Zero-Ceremony Configuration & Operator CLI

Project `.alex/simworld.toml` (overlays `~/.alex/simworld.toml`):

```toml
enabled = true
backend = "hybrid" # "hybrid" (deterministic fixtures + persona) | "external_rpc" (neural world model)
scenarios_dir = ".alex/simworld/scenarios"
holdout_lock = ".alex/simworld/holdout.lock.json"
max_turns = 20

# Optional rotating actor models (anti-overfitting rule: >=2 distinct models for LLM persona runs)
[[actors]]
name = "scripted-default"
provider = "scripted"
```

### CLI Surface (`alex simworld ...` / `alex-simworld ...`)

- `alex-simworld --alex-manifest` — RFC 0001 plugin manifest.
- `alex-simworld validate [--dir PATH] [--json]` — validate `.alex/simworld.toml`, scenarios, and holdout lock.
- `alex-simworld serve-rpc [--dir PATH]` — serve the 5-method JSON-RPC `WorldProvider` over stdin/stdout.
- `alex-simworld replay --suite PATH (--agent-cmd CMD | --agent-script PATH) [--baseline-cmd CMD | --baseline-script PATH] [--seed N] [--backend-key PUBLIC_KEY] [--out REPORT.json]` — run offline shadow replay and print the v2 summary below.
- `alex-simworld export-trajectories --report REPORT.json --out OUT.jsonl [--dpo-out DPO.jsonl]` — export verified, PII-free, non-holdout trajectories.
- `alex-simworld holdout lock --suite PATH --out LOCK.json` / `holdout verify --suite PATH --lock LOCK.json` — pin and verify locked holdout scenario hashes.
- `alex-simworld evolution init-gen ... --replay-report REPORT.json --backend-key PUBLIC_KEY` / `promote ...` / `verify --state-dir STATE_DIR` — Day-1 manual operator loop commands writing and verifying frozen v1 evolution contracts.

### Replay evidence v2

`alex.simworld.replay_report.v2` separates `behavioral_pass` (the previous shadow comparison) from `rankable` (complete measured evidence for every candidate and baseline turn). Both must hold for `simworld_pass`. A failed agent with complete measurements still counts in a comparison. A missing measurement is unknown. Old reports remain readable for trajectory export. The five WorldProvider methods and the evolution v1 generation schema are unchanged.

- Scripted replies, including defaults, have no timing or cache credit. Use these for functional tests. A hard latency oracle fails if even one turn lacks a positive duration or the trajectory is empty.
- The runner times each command from launch through output decoding on a monotonic clock, rounded up to milliseconds with a 1 ms minimum on completion, even if the clock did not advance. This includes process startup and excludes the subsequent world step. This measures command latency, not speech onset or first-token latency. The runner ignores driver-supplied `latency_ms` and `kv_hit_rate`.
- Each arm reports turn counts, coverage, nearest-rank p95 and the ratio of summed cached tokens to summed prompt tokens. A missing counter, zero prompt denominator, impossible hit count, unsigned turn, or script, demo or replay source prevents a cache score for that arm. Zero observed hits are valid. Mixed arms cannot rank.
- For measured runs, pin a trusted backend's hex-encoded 32-byte Ed25519 **public** key with `--backend-key FILE`. The command input carries `arm` (`candidate` or `baseline`), `request_id` (fresh UUID), `scenario_id`, `seed`, `turn` (one-based) and `observation`. Relay the backend's optional `backend_receipt` alongside `agent_reply` and `tool_calls`. Use `alex_protocol::simworld::campaign::BackendReceipt::signing_bytes` to sign the arm, completed action and backend counters in the `alex.simworld.backend.v2` domain. Keep the arm in adapter metadata outside model prompts. Earlier signatures without an arm cannot qualify. The receipt has `request_id`, `source` (`live`, `script`, `demo`, `replay`), `prompt_tokens`, `cached_tokens` and `signature_hex`. A signing service must observe the complete turn, own the usage data, and keep its signing key outside the driver. A mismatched ID or signature with a pinned key aborts replay. Without a key the command runs as a diagnostic.
- `evolution init-gen` now needs both the v2 report and the trusted public key. It verifies signatures again and rebuilds the proof from the recorded rows. There is no default passing proof. Keep the report in runner-controlled storage. Signatures cover the arm, backend response and usage. The runner remains responsible for timing, scenario selection and scoring. The trust boundary includes the operator, the selected backend and the runner. This release supplies the verifier and a test signer only. An ordinary command adapter needs a backend integration before its output qualifies.
