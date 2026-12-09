# Harbor Benchmark Harness Adapter (`automagik-si/alex`)

Run reproducible, model-controlled evaluations and official submissions on **Terminal-Bench 4** (`terminal-bench/terminal-bench@4`) and **Terminal-Bench 2.0** (`terminal-bench@2.0`) via [Harbor](https://hub.harborframework.com).

## Quickstart — Terminal-Bench 4 (66 Tasks, Official Harbor Hub Dataset)

```bash
uv tool install harbor

export ALEX_BASE_URL="https://llm.automagik.si/v1"
export ALEX_API_KEY="your-key"
export OPENAI_BASE_URL="$ALEX_BASE_URL"
export OPENAI_API_KEY="$ALEX_API_KEY"

# 1. Run `alex` (auto-installs fully-static musl Linux binary — works on all 66/66 TB4 containers)
PYTHONPATH=. harbor run \
  -d terminal-bench/terminal-bench@4 \
  --agent-import-path benchmarks.harbor.alex_agent:AlexHarnessAgent \
  --model openai/alex \
  --ak reasoning_effort=high \
  --ak max_turns=400 \
  --n-concurrent 4 \
  --jobs-dir ./jobs/tb4-alex

# Fast local binary iteration (uploads local static binary in <0.2s without network fetch):
PYTHONPATH=. harbor run \
  -d terminal-bench/terminal-bench@4 \
  --agent-import-path benchmarks.harbor.alex_agent:AlexHarnessAgent \
  --model openai/alex \
  --ak local_bin=./target/x86_64-unknown-linux-musl/release/alex \
  --ak reasoning_effort=high \
  --ak max_turns=400 \
  --n-concurrent 4

# 2. Summarize pass rate, KV hit %, EconomicsLedger, Task Bench & Final-Answer Unslop v2
python3 benchmarks/harbor/summarize_tb4.py ./jobs/tb4-alex --audit

# 3. Inspect ATIF trajectories locally or upload for official submission
harbor view ./jobs/tb4-alex
harbor upload ./jobs/tb4-alex
```

## Portability Across All 66 Terminal-Bench 4 Containers

`install.sh` automatically prefers the fully-static `x86_64-unknown-linux-musl` release binary on Linux `x86_64` (zero `GLIBC_*` dependency — runs identically on `ubuntu:22.04`, `ubuntu:24.04`, `debian:12-slim`, `python:3.11..3.13-slim`, `coqorg/coq`, `nvidia/cuda`, `fedora:42`, and Alpine), with bundled Mozilla WebPKI root certificates so even `ca-certificates`-free containers connect cleanly over HTTPS.

## ATIF Trajectories, EconomicsLedger & Final-Answer Unslop v2

`AlexHarnessAgent` downloads `/tmp/alex-harbor-report.json` and the native session JSONL from the container, exports a validated Harbor **ATIF `trajectory.json`**, and surfaces:
- `n_input_tokens`, `n_cache_tokens`, `n_output_tokens`, `kv_cache_hit_pct`, `kv_thrash_turns`
- `economics` (`EconomicsLedger`: per-operation `injected_tokens`, `carried_kv_token_turns`, `kv_cache_avoided_prefill_tokens`, `context_share_pct`, plus gateway-measured `USD`/`Wh`)
- `task_bench` (per-worker disposable `task` duration, tokens, KV hit, and exit status)
- `edit_stats` (`attempts`, `succeeded`, `failed`, `by_match_kind`, `by_error_class`)
- `final_answer_slop` (`alex-bench-final-answer-slop-v2`, `spec_sha256: 59d6005fa6af...`): 100% data/token-driven, zero hardcoded word lists, strictly post-`</think>`, CommonMark fence-immune, privacy-scrubbed receipts.

## Adapter Options (`--ak key=value`)

| Option | Default | Purpose |
|---|---|---|
| `reasoning_effort` (alias `thinking`) | `high` | Thinking effort (`off`, `low`, `medium`, `high`, `xhigh`) |
| `max_turns` | `400` | Maximum turns per task (`0` = flexible up to 1000) |
| `local_bin` (or `ALEX_LOCAL_BIN`) | *(unset)* | Upload a local static Linux `alex` binary directly into the container |
| `local_mcp_bin` (or `ALEX_LOCAL_MCP_BIN`) | *(auto sibling)* | Upload a local static Linux `alex-mcp` plugin binary when MCP servers are configured |
| `install_channel` (or `ALEX_HARBOR_VERSION`) | `edge` | Release channel/tag for `install.sh` (`edge`, `stable`, `v0.5.0`) |
