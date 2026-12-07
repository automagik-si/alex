# Alex

[![CI](https://github.com/automagik-si/alex/actions/workflows/ci.yml/badge.svg)](https://github.com/automagik-si/alex/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Fast, headless, Automagik-native Rust coding, multimodal, and benchmark agent runtime for open-weight models (tuned for Qwen4-35B-A3B on `https://llm.automagik.si/v1`).**

### Architectural Boundary (By Design)
- **`alex`** is purely the **headless Rust CLI, agent runtime, and benchmark engine** (`alex`, `alex-bench`, `alex-agentd`, plus compatibility alias `alex-harness -> alex`). It ships **no standalone desktop app** and **no bundled DSH/UI plugins**.
- **[Automagik](https://github.com/automagik-si/automagik)** is the desktop/web UI (consuming `alex run --events-jsonl` or `alex-agentd`).

---

## Install

### Prebuilt Binaries (Linux `x86_64` & macOS Apple Silicon `arm64`, SHA-256 verified, zero compile)

```bash
# Latest stable release (recommended)
curl -fsSL https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh | bash

# Rolling `edge` channel (latest commit on `dev`, prebuilt — no compiler needed)
curl -fsSL https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh | bash -s -- --edge

# Pin a specific version or build a specific commit from source
curl -fsSL https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh | bash -s -- --version v0.5.0
curl -fsSL https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh | bash -s -- --from-source --ref dev

# Self-update later in place (SHA-256 verified, atomic, zero compiler)
alex update              # Latest stable release
alex update --edge       # Latest rolling dev commit
alex update --check      # Read-only version check
```

### From a Local Clone

```bash
./install.sh                  # Build release binaries and install to ~/.local/bin
./install.sh --symlink        # Dev mode: symlink target/release/* into ~/.local/bin
./install.sh --with-audio-devices  # Optional: enable host audio capture (cpal/ALSA)
```

Optional host audio capture (`cpal`/ALSA) is gated behind `--features audio-devices`, so default headless Linux builds require zero system audio dev packages.

---

## Quick Start

```bash
# Sign in once via Automagik ID SSO (zero dependencies; works locally & over SSH)
alex login
alex whoami

# Discover live models on https://llm.automagik.si/v1
alex models

# Use the official Codex TUI or Claude Code CLI pointed directly at Alex (Qwen4 + native multimodal)
alex codex
alex claude

# Or run `alex app-server` standalone (Codex JSON-RPC 2.0 ws:// / unix:// / stdio:// + OpenAI /v1/* + Anthropic /v1/messages)
alex app-server --listen ws://127.0.0.1:8787
# Then connect any Codex client: codex --remote ws://127.0.0.1:8787

# Run a coding task directly with streamed dimmed thoughts & latency metrics
alex -m alex-swarm --thinking high --show-thinking \
  "Inspect Cargo.toml and summarize the workspace crates in 3 bullets."

# Measure TTFT, first_answer_ms, decode/E2E tok/s, and LiteLLM overhead
alex run --model alex-eco --thinking minimal --no-tools --output-json report.json \
  -p "What is 17 * 23?"

# Structured live NDJSON event stream on stdout (consumed by Automagik UI)
alex run --events-jsonl --model alex-swarm --thinking high \
  -p "Inspect the repo and summarize."

# Realism Mark v2.0 (native --harness alex with Visual QC + subagent telemetry)
realism-bench run r-rain-window --suite 2.0 --headless --harness alex --model alex-swarm --effort high

# Unfold Bench & Open AA-Mirror concurrent evals (sovereign raw JSONL + contamination-safe receipt.json)
alex-bench eval --suite aime2025 --dataset aime2025.jsonl --model alex-bench-bf16 --concurrency 4
alex-bench eval --suite unfold-voice --dataset voice.jsonl --model alex-voice --thinking off --temperature 0.0
alex-bench eval --suite unfold-memory --dataset memory.jsonl --model alex-voice --thinking off

# Sign out (removes ~/.config/alex/credentials.json)
alex logout
```

---

## Key Capabilities

- **Zero-Dependency Automagik ID SSO (`alex login` / `whoami` / `logout`):** native OIDC device flow against `https://llm.automagik.si/oidc/cli/device`, saving mode-`0600` `~/.config/alex/credentials.json` (also supports `--api-key`, `--no-browser`, `--create`, and env vars `AUTOMAGIK_LLM_API_KEY`, `ALEX_API_KEY`, `OPENAI_API_KEY`).
- **Mandatory Full-Think Replay:** captures and replays verbatim `messages[].reasoning_content` across every assistant turn, including turns with `tool_calls`.
- **Official Qwen4 Sampling Profiles:**
  - Thinking (`minimal`/`low`/`medium`/`high`/`xhigh`, with `minimal` mapped to Qwen4 native `low`): `temperature=1.0`, `top_p=0.95`, `top_k=20`, `chat_template_kwargs: { enable_thinking: true, preserve_thinking: true }`, `reasoning_effort`, model-aware `max_tokens` (`49152` coding, `16384` `alex-vision`, `1024` `alex-voice`).
  - Non-Thinking (`off`): `temperature=0.7`, `top_p=0.80`, `top_k=20`, `presence_penalty=1.5`, `chat_template_kwargs: { enable_thinking: false }`.
- **Continuous-Context KV-Stable Compaction (`v0.5.0`):** stays 100% strictly append-only below 78% utilization (zero mid-run PNG folding, effort-constant spiral recovery, shared subagent prefix + `X-Session-ID` affinity), then fires Stage-2 `<state_snapshot>` on the first trigger while retaining a **30K–60K verbatim token tail** (`~36.7K` on 131K Qwen4, `60K` on 256K) to eliminate post-compaction correction spikes.
- **Non-Hanging Codex Process-Group Shell & Edit v2 (`v0.5.0`):** isolated process groups (`setsid`/`setpgid` + `PR_SET_PDEATHSIG` + `killpg` cleanup, `stdin=/dev/null`, 2s pipe drain, partial output preserved on timeout, UTF-8 byte caps) and multi-tier `edit` v2 (exact/trimmed/normalized/indented re-indent, auto-stripped line-number prefixes, `already_applied`, ±3 line post-edit snippet, atomic multi-hunk `edits[]`, optional `line` hint, and SHA-256 stale-file guard).
- **Codex & Claude Code Bridges (`alex codex` / `alex claude`):** native Codex `app-server` JSON-RPC 2.0 parity (`ws://`, `unix://`, `--stdio`) + Anthropic `/v1/messages` & `/v1/messages/count_tokens` bridge with Full-Think replay and `/v1/live` realtime voice.
- **Native Inline Lossless PNG & Omnipresent Multimodal (`view_image`, `zoom_image`, `view_media`):** raw `image/png` base64 (`data:image/png;base64,...`) stored content-addressed (`media/<sha256>.png`) with normalized-bbox lossless `zoom_image` crop, plus native audio/video/PDF attachments.
- **Mandatory Visual QC Gate (`--visual-qc`):** intercepts premature completion after code edits until rendered checkpoint PNGs have been inspected inline via `view_image` and `realism-bench check` exits `0`.
- **Parallel N-Slot Subagents (`spawn_agent`):** bounded concurrent worker fan-out with byte-identical shared RadixAttention prefixes and canonical session JSONL telemetry (`~/.alex-harness/sessions/<encoded-cwd>/<run_id>.jsonl` + `<run_id>/<subagent>.jsonl`).
- **First-Class KV-Cache, Edit & Latency Telemetry:** logs per-turn `prompt_tokens`, `cached_tokens`, actual vs predicted `(N - delta) / N` KV hit rate, `kv_thrash_turns`, `edit_stats` by `match_kind`/`error_class`, `cap_exit_reason`, `ttft_ms`, `first_answer_ms`, `decode_tok_s`, `e2e_tok_s`, and LiteLLM headers across `RunReport`, `--events-jsonl`, and session JSONL; plus [Harbor Terminal-Bench 2.0 adapter](benchmarks/harbor/README.md).
- **Zero-Retention Default:** sends `"store": false` and `"stream_options": { "include_usage": true }` on every turn.

---

## Workspace Crates

| Crate | Role |
|---|---|
| `alex-harness` | Primary headless runtime & CLI binary (`alex`), live view & NDJSON stream, native coding tools (`read`, `write`, `edit`, `bash`, `grep`, `glob`, `view_image`, `spawn_agent`), visual QC gate, context compaction, session telemetry |
| `alex-agentd` | Persistent daemon, canonical stamped journal, context fold, Automagik ID device auth (`auth.rs`), content-addressed `media.rs` (PCM + lossless PNG), and `alex_llm.rs` Qwen4 OpenAI-compatible HTTP/SSE client with latency & gateway header profiling |
| `alex-protocol` | Wire protocol v2, monotonic stamped `Envelope`, additive events |
| `alex-tasks` | Pure, clock-injected, fsynced durable task ledger |
| `alex-bench` | Concurrent Unfold Bench & Open AA-Mirror eval runner (`alex-bench eval`), sealed suite registry, and veto/mandatory scorer |
| `alex-deploy` | Immutable artifact store, transactional controller, and hardened `selfrepo` |
| `alex-voice` | Device-independent voice core (`PlayQueue`, `SpeechOwner`, VAD, resampler, WAV) |

## Build & Test

```bash
cargo check --workspace --all-targets
cargo test --workspace
cargo build --release -p alex-harness --bin alex -p alex-bench --bin alex-bench -p alex-agentd --bin alex-agentd
```

## License

[Apache-2.0](LICENSE) · See [NOTICE](NOTICE).
