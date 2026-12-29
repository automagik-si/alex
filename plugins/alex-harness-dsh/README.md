# `@automagik/alex-harness-dsh`

Unified **Alex Harness** plugin for Automagik / DeepSeek Harness (`DSH >= 0.3.0-rc.1`).

Revamps and unifies the full Unfold DSH plugin surface onto **`automagik-si/alex`** with zero duplicate copies and zero legacy Desktop preload lock-in:

- **Serverless-First Rust Core (`alex app-server`, optional `alex daemon`):** Auto-spawns and supervises a private per-instance `alex app-server --lifeline-stdin` in `<DSH_HOME>/alex-runtime/` (mode `0700`, `0600` UDS `control.sock`, `0600` per-start random bearer token, `0600` `observer.addr`). Zero inner VM/hypervisor bloat — Arca owns container sandboxing ("one Alex, one sandbox").
- **Native OpenAI-Compatible Schema (`/v1/*`):** Serves standard `/v1/models` (the three tiers `alex`, `alex-eco` and `alex-free`, plus the models your provider lists), `/v1/chat/completions` (streaming SSE + JSON with `reasoning_content`, `tool_calls`, `usage`), and `/v1/responses` (streaming SSE + JSON), alongside live `/v1/status` telemetry (TTFT, `decode_tok_s`, KV-cache hit rate, context occupancy) and live `/v1/answer-with` model + thinking switching.
- **Unified `alex` Bot Role:** Registers the Alex Bot (`kind: 'alex'`, `existingSessionId: 'alex-root'`, one-time `alex.json` creation record, `main: false` beside the user's Main Bot on ordinary hosts, `main: true` only under `AUTOMAGIK_HOST=alex`) and feeds Automagik's native `team.hooks.botModels('alex', ...)` picker.
- **Complete Inspector Suite (Zero Feature Loss):**
  - **Presence** (live WebGL/2D cosmic dust canvas)
  - **Mind** (plain-sentence episode grouping, per-event audit drawer, append-only local suggestions log)
  - **5-Lane Real-Time Trajectory** (`Hear`, `Think`, `Speak`, `Act`, `Life` ledger + timing overview + inspector; leaves upstream Trajectory untouched on non-Alex sessions)
  - **Events** (bounded protocol v2 stream with PR #5 hardened streaming redaction)
  - **Setup & Status** (effective config, masked auth source, live TTFT / `decode_tok_s` / KV-cache telemetry, live model/thinking switcher)
  - **Capabilities** (benchmark-backed scorecard map pushed on run land)
  - **Opt-in Loopback Bridge** (`bridge.enabled: false` by default; per-start random bearer key, explicit session subscriptions, draft-only send)

## Quick Start

1. Install and authenticate the `alex` Rust binary:
   ```bash
   alex login
   alex whoami
   ```
2. Install this plugin into your Automagik profile:
   ```bash
   dsh plugin --profile <profile> add /path/to/plugins/alex-harness-dsh
   ```
3. Build & verify locally:
   ```bash
   npm run build
   npm run build:check
   npm test
   ```
