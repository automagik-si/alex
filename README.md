# Alex

[![CI](https://github.com/automagik-si/alex/actions/workflows/ci.yml/badge.svg)](https://github.com/automagik-si/alex/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Fast, *corpo leve*, Automagik-native Rust coding & multimodal agent runtime (`alex` Core + monorepo `plugins/`).**

### Architecture ([RFC 0001](docs/rfcs/0001-core-and-plugins.md))
- **Small, substrate-agnostic Core (`alex`):** Static Rust binary (`~8–11 MiB`) containing the agent loop, inline Ratatui TUI, Automagik ID auth, canonical 3-tier model catalog (`alex`, `alex-eco`, `alex-free`), progressive self-driving `--help` tree, unified `~/.alex/` home, `SYSTEM.md` overrides, and flat `.alex/tasks/*.md` disposable worker plugins.
- **Monorepo `plugins/` (RFC 0001):** [`plugins/mcp`](plugins/mcp/Cargo.toml) (`alex-mcp`, zero-config Ask-to-Pair MCP v2 on `rmcp 3.12`) and [`plugins/alex-harness-dsh`](plugins/alex-harness-dsh/README.md) already ship under `plugins/`, backed by Core's `~/.alex/plugins/` Ed25519/SHA-256 verified loader and KV-preserving partial disclosure (`unlock_plugin`, `tool_search`, `tool_call`). Remaining Phase 3 extractions (`sandbox`, `serve`, `bridges`, `voice`, `bench`) will follow while `daemon`, `app-server`, `codex`, and `claude` remain built-in today.
- **Tight with Arca:** Runs identically bare on a laptop, inside an optional local sandbox, or scaled across Arca Firecracker / Incus containers (Disposable Meeseeks, Permanent Living Boxes, Coworker 1:Many, and hermetically isolated Fractal CX).

---

## Install

### Prebuilt Core Binary (Linux `x86_64` static musl & glibc, macOS Apple Silicon `arm64`, SHA-256 verified)

```bash
# Latest stable release (recommended)
curl -fsSL https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh | bash

# Rolling `edge` channel (latest commit on `dev`, prebuilt — no compiler needed)
curl -fsSL https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh | bash -s -- --edge

# Pin a specific version or build from source
curl -fsSL https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh | bash -s -- --version v0.5.0
curl -fsSL https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh | bash -s -- --from-source --ref dev

# Self-update later in place (SHA-256 verified, atomic)
alex update              # Latest stable release
alex update --edge       # Latest rolling dev commit
alex update --check      # Read-only version check
```

### From a Local Clone

```bash
./install.sh                  # Build `alex` Core release binary and install to ~/.local/bin
./install.sh --symlink        # Dev mode: symlink target/release/alex into ~/.local/bin
./install.sh --with-audio-devices  # Optional: include live host audio capture (`--features audio-devices`)
```

Live audio/voice modules are gated behind `--features voice` / `--features audio-devices`, so default builds need zero system audio libraries.

---

## Quick Start

```bash
# Sign in once via Automagik ID SSO (stores mode-0600 ~/.alex/credentials.json;
# silently reads legacy ~/.config/alex/credentials.json and read-only /run/arca-secrets/*)
alex login
alex whoami

# Interactive inline Ratatui TUI (native scrollback, @file picker, /model, /thinking, /fast)
alex

# Navigate progressive help (partial disclosure for humans & LLMs)
alex --help
alex help run
alex help run prompt

# Canonical 3-tier defaults (live-enriched from GET /v1/models)
alex models
alex "Inspect Cargo.toml and summarize the workspace crates in 3 bullets."
alex --fast "Fix the failing unit test and verify."
alex -m alex-eco --thinking low --no-tools --output-json report.json -p "What is 17 * 23?"
alex -m alex-free "Explain Rust's borrow checker in 3 sentences."

# Host / IDE servers & external CLI proxies (moving into monorepo `plugins/` in RFC 0001 Phase 3)
alex codex
alex claude
alex app-server --listen ws://127.0.0.1:8787

# Use your own key, and optionally the gateway it belongs to
alex login --api-key KEY --base-url https://gateway.example/v1

# Sign out (also forgets the saved endpoint)
alex logout
```

---

## Key Capabilities

- **Unified `~/.alex/` Home & `SYSTEM.md` Precedence:** All state (`credentials.json`, `config.json`, `SYSTEM.md`, `tasks/`, `sessions/`, `runtime/`) lives under `~/.alex/` (`$ALEX_HOME`), with silent legacy fallback for `~/.config/alex/credentials.json` and read-only Arca `/run/arca-secrets/*`. Override the model-agnostic Core prompt via `--system` / `--system-file` > `<cwd>/.alex/SYSTEM.md` > `~/.alex/SYSTEM.md`, while keeping `<cwd>/AGENTS.md` in `<workspace_instructions>` for RadixAttention KV sharing (and blocking untrusted workspace prompts when `ALEX_POLICY_LOCKED=1`).
- **3 Canonical User Tiers + `--fast` Mode:** `alex` (default paid orchestrator), `alex-eco` (lowest energy & cost), and `alex-free` (community free tier). `--fast` / `/fast` fails closed on `alex-eco` and `alex-free`, never silently billing paid tokens.
- **Disposable Single-Window `task` Workers & Flat `.alex/tasks/*.md` Plugins:** Drop plain-Markdown files into `~/.alex/tasks/<name>.md` or `<cwd>/.alex/tasks/<name>.md` (zero folders, zero frontmatter). Workers run in a single 64K window (48K soft wrap-up, zero compaction) with byte-identical RadixAttention prefixes and automatic `alex-swarm` routing under `alex`.
- **Full-Think Replay & KV-Stable Compaction:** Replays verbatim `messages[].reasoning_content` across every assistant turn including tool calls, stays 100% append-only below 78% utilization, and fires Stage-2 `<state_snapshot>` with a 30K–60K verbatim tail when needed.
- **Non-Hanging Process-Group Shell & Edit v2:** Isolated process groups (`setsid`/`setpgid` + `PR_SET_PDEATHSIG` + `killpg`, `stdin=/dev/null`, 2s pipe drain, partial output on timeout) and multi-tier `edit` v2 (exact/trimmed/normalized/re-indent, atomic multi-hunk `edits[]`, SHA-256 stale-file guard).
- **Native Inline Lossless PNG & Multimodal (`view_image`, `zoom_image`, `view_media`):** Raw `image/png` base64 (`media/<sha256>.png`) with normalized-bbox lossless `zoom_image` crop, plus audio/video/PDF support.
- **First-Class Economics, KV-Cache & Benchmark Telemetry:** Logs `EconomicsLedger` (`injected_tokens`, `carried_kv_token_turns`, `kv_cache_avoided_prefill_tokens`, gateway-measured `USD`/`Wh`), `Task Bench` receipts, KV hit/thrash rates, `edit_stats`, TTFT/decode tok/s, plus [Harbor Terminal-Bench 4 adapter & zero-word-list Final-Answer Unslop v2](benchmarks/harbor/README.md).
- **Zero-Retention Default:** Sends `"store": false` and `"stream_options": { "include_usage": true }` on every turn.

---

## Workspace Crates & Plugins

| Path | Role |
|---|---|
| `crates/alex-harness` | Pure substrate-agnostic Core CLI & runtime (`alex`, ~8.7 MiB): agent loop, tools, `SYSTEM.md` & `.alex/tasks/*.md`, compaction, `EconomicsLedger`, Ed25519 plugin loader & KV-safe meta-tool bridge |
| `crates/alex-tui` | Codex-grade inline Ratatui TUI (native scrollback, `@file` fuzzy picker, `/model`, `/thinking`, `/fast`) |
| `crates/alex-agentd` | Shared `alex_llm` OpenAI-compatible HTTP/SSE client & canonical model catalog, Automagik ID device auth (`auth.rs`), SHA-256 self-updater, content-addressed `media.rs`, and persistent guest daemon |
| `crates/alex-protocol` | Wire protocol v2, monotonic stamped `Envelope`, additive events |
| `crates/alex-voice` | Pure-Rust device-independent voice DSP core (`PlayQueue`, `SpeechOwner`, VAD, echo monitor, resampler, WAV) shared by `plugins/voice` and `plugins/bench` |
| `plugins/mcp` | Zero-config Ask-to-Pair MCP v2 plugin (`alex-mcp` on `rmcp 3.12`, SEP-2575 stateless + SEP-2549 cache + delimiter-aware partial tool disclosure) |
| `plugins/sandbox` | Two-tier sandbox plugin (`alex-sandbox`): 0ms OS guardrails (`bwrap`/Seatbelt) + Arca-compatible portable Living Box `export`/`import` with fail-closed secret hygiene |
| `plugins/serve` | Server plugin (`alex-serve`): `alex daemon` & `alex app-server` (HTTP/SSE `/v1/*`, Anthropic `/v1/messages`, Codex JSON-RPC 2.0, Coworker & Fractal CX hosting) |
| `plugins/bridges` | External CLI proxy plugin (`alex-bridges`): ephemeral local proxies for `alex codex` and `alex claude` |
| `plugins/voice` | Live audio plugin (`alex-voice`): `cpal`/macOS VPIO capture & playout, duplex host bridge (`POST /v1/task`), and async disposable `task` callback delegation |
| `plugins/bench` | Unified `Alex-Bench` scientific evaluator plugin (`alex-bench`): concurrent HTTP evals, deterministic voice/text contract scorers, `bench_receipt_v1` v2.0 & fail-closed privacy gate |
| `plugins/alex-harness-dsh` | Automagik / DSH UI plugin (Presence, Mind, 5-Lane Trajectory, Events, Setup, Capabilities) |
| `benchmarks/harbor` | Harbor 0.28+ Terminal-Bench 4 adapter, `summarize_tb4.py`, and canonical zero-word-list `final_answer_slop.py` v2 |

---

## How Alex Compares

| Dimension | Alex (Rust Core + Plugins) | Typical Managed-Runtime CLI Agents |
|---|---|---|
| **Binary & Runtime** | Single `~8–11 MiB` static Rust binary (`x86_64` musl/glibc, macOS `arm64`), SHA-256 verified; zero system audio libraries required by default | Node.js or Python interpreter plus external package trees and runtime dependency overhead |
| **License** | Permissive open source ([Apache License, Version 2.0](LICENSE)) | Often proprietary binaries, source-available terms, or single-vendor commercial wrappers |
| **Retention Default** | Zero-retention default (`"store": false` and `"stream_options": { "include_usage": true }` on every turn), mode-0600 `~/.alex/credentials.json`, read-only `/run/arca-secrets/*`, `ALEX_POLICY_LOCKED=1` | Retention varies by client and provider; frequently relies on server-side thread persistence unless explicitly opted out |
| **KV Cache & Reasoning** | Verbatim `messages[].reasoning_content` full-think replay across turns and tool calls, 100% append-only below 78% utilization, Stage-2 `<state_snapshot>` with 30K–60K verbatim tail, and RadixAttention prefix preservation (including single-window 64K `task` workers with 48K soft wrap-up) | Often mutate system/tool prefixes mid-session, drop reasoning traces between tool turns, or compact early in ways that thrash prefix caches |
| **Native Multimodal** | Inline lossless `image/png` base64 (`media/<sha256>.png`) with normalized-bbox lossless `zoom_image` crop (`view_image`, `zoom_image`, `view_media`), plus audio, video, and PDF support | Text-first workflows or lossy image downscaling; audio, video, and PDF typically require external helper scripts |
| **MCP & Tool Disclosure** | Zero-config Ask-to-Pair MCP v2 (`plugins/mcp`, `rmcp 3.12`) with SEP-2575 stateless transport, SEP-2549 caching, and delimiter-aware partial disclosure (`unlock_plugin`, `tool_search`, `tool_call`) | Eagerly inject full JSON tool schemas for every configured server upfront, consuming context and destabilizing prefix caches |
| **Plugin Integrity** | Monorepo `plugins/` loaded via `~/.alex/plugins/` with Ed25519 + SHA-256 verification, plus flat plain-Markdown `.alex/tasks/*.md` worker plugins (zero folders, zero frontmatter) | Unverified package-manager plugins or arbitrary shell hooks running with ambient host privileges |
| **Sandboxing & Tiers** | Same binary runs bare on a laptop, inside optional 0ms OS guardrails (`bwrap`/Seatbelt via `plugins/sandbox`), or across Arca Firecracker / Incus containers; canonical `alex` / `alex-eco` / `alex-free` tiers with fail-closed `--fast` and `EconomicsLedger` (`USD`/`Wh`) | Typically tied to local host execution or a single vendor's cloud sandbox and billing tier without fail-closed tier guards |

---

## FAQ

1. **What is Alex, and how does it relate to Alexandria?**  
   Alex is an Apache-2.0 Rust coding and multimodal agent runtime (`alex` Core + monorepo `plugins/`) built to run identically on laptops, local sandboxes, and Arca Firecracker / Incus containers. It pairs with [Alexandria](https://automagik.si/alexandria/) ([automagik-si/alexandria](https://github.com/automagik-si/alexandria)), Automagik's open-intelligence model roster and consumer-GPU inference recipes powering Alex's canonical tiers and benchmarks.

2. **How is Alex licensed?**  
   Alex is open source under the [Apache License, Version 2.0](LICENSE).

3. **Why does Alex separate a small Rust Core from monorepo `plugins/`?**  
   Per [RFC 0001](docs/rfcs/0001-core-and-plugins.md), keeping `alex` Core as a `~8–11 MiB` static Rust binary keeps installs small, startup fast, and Core substrate-agnostic (default builds need zero system audio libraries). Capabilities such as `plugins/mcp`, `plugins/sandbox`, `plugins/serve`, `plugins/bridges`, `plugins/voice`, `plugins/bench`, and `plugins/alex-harness-dsh` stay modular, backed by Ed25519 + SHA-256 verification under `~/.alex/plugins/` and KV-preserving partial disclosure (`unlock_plugin`, `tool_search`, `tool_call`).

4. **Does Alex retain prompts or session data on the server by default?**  
   No. Alex sends `"store": false` and `"stream_options": { "include_usage": true }` on every turn for a zero-retention default. Credentials are stored locally with mode-0600 permissions in `~/.alex/credentials.json` (with read-only `/run/arca-secrets/*` support), and `ALEX_POLICY_LOCKED=1` blocks untrusted workspace prompt overrides.

5. **How do the `alex`, `alex-eco`, and `alex-free` tiers work?**  
   Alex provides three canonical model tiers (`alex` default paid orchestrator, `alex-eco` lowest energy & cost, and `alex-free` community free tier), live-enriched from `GET /v1/models` (`alex models`). `--fast` / `/fast` fails closed on `alex-eco` and `alex-free` so it never silently bills paid tokens, while `EconomicsLedger` tracks gateway-measured `USD`/`Wh` and KV-cache savings.

6. **How does Alex preserve KV cache across MCP tools, multimodal inputs, and long sessions?**  
   `plugins/mcp` (`alex-mcp` on `rmcp 3.12`) uses SEP-2575 stateless transport, SEP-2549 caching, and partial tool disclosure instead of flooding the prompt with unused schemas. Across turns, Alex replays verbatim `messages[].reasoning_content`, stays 100% append-only below 78% utilization, falls back to Stage-2 `<state_snapshot>` with a 30K–60K verbatim tail when needed, delegates bounded work to single-window 64K disposable `task` workers, and handles inline lossless PNG (`view_image`, `zoom_image`), audio, video, and PDF (`view_media`) natively.

7. **Can I run Alex locally, inside a sandbox, or on Arca?**  
   Yes. Install the SHA-256 verified binary with `install.sh` to run directly on Linux (`x86_64` musl/glibc) or macOS (`arm64`), add optional 0ms OS guardrails (`bwrap`/Seatbelt) and portable Living Box `export`/`import` via `plugins/sandbox`, or scale the same binary across Arca Firecracker / Incus containers (Disposable Meeseeks, Permanent Living Boxes, Coworker 1:Many, and hermetically isolated Fractal CX).

---

## Roadmap

See [ROADMAP.md](ROADMAP.md) for upcoming milestones (including Q1 2027 OAuth WAG / ID-JAG client support in `plugins/mcp`) and the documented 4-Layer Agent Security Model.

## Build & Test

```bash
cargo check --workspace --all-targets
cargo test --workspace
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
