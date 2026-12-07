# Harbor Benchmark Harness Adapter (`automagik-si/alex`)

Run model-controlled head-to-head evaluations and official submissions on **Terminal-Bench 4** (`terminal-bench/terminal-bench@4`) and **Terminal-Bench 2.0** (`terminal-bench@2.0`) comparing **`alex`** against **`codex`**, **`claude-code`**, **`pi`**, and **`opencode`** via [Harbor](https://hub.harborframework.com).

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
  --model openai/alex-swarm \
  --ak reasoning_effort=high \
  --ak max_turns=200 \
  --n-concurrent 8 \
  --jobs-dir ./jobs/tb4-qwen4-alex

# Fast local binary iteration (uploads local static binary in <0.2s without network fetch):
PYTHONPATH=. harbor run \
  -d terminal-bench/terminal-bench@4 \
  --agent-import-path benchmarks.harbor.alex_agent:AlexHarnessAgent \
  --model openai/alex-swarm \
  --ak local_bin=./target/x86_64-unknown-linux-musl/release/alex \
  --ak reasoning_effort=high \
  --ak max_turns=200 \
  --n-concurrent 8

# 2. Inspect ATIF trajectories locally or upload for official submission
harbor view ./jobs/tb4-qwen4-alex
harbor upload ./jobs/tb4-qwen4-alex

# 3. Run paired competitor baselines on the exact same model & dataset
for AGENT in codex claude-code opencode pi; do
  harbor run \
    -d terminal-bench/terminal-bench@4 \
    --agent "$AGENT" \
    --model openai/alex-swarm \
    --n-concurrent 8 \
    --jobs-dir "./jobs/tb4-qwen4-${AGENT}"
done
```

## Portability Across All 66 Terminal-Bench 4 Containers

`install.sh` automatically prefers the fully-static `x86_64-unknown-linux-musl` release binary on Linux `x86_64` (zero `GLIBC_*` dependency — runs identically on `ubuntu:22.04`, `ubuntu:24.04`, `debian:12-slim`, `python:3.11..3.13-slim`, `coqorg/coq`, `nvidia/cuda`, `fedora:42`, and Alpine).

## ATIF Trajectories & Harness Tax Telemetry

`AlexHarnessAgent` downloads `/tmp/alex-harbor-report.json` and the native session JSONL from the container, exports a validated Harbor **ATIF `trajectory.json`**, and populates Harbor's `AgentContext` with:
- `n_input_tokens`, `n_cache_tokens`, `n_output_tokens`
- `kv_cache_hit_pct` and `kv_thrash_turns` (non-compacted turns trailing predicted `(N - delta) / N` by `> 5 pp`)
- `edit_stats` (`attempts`, `succeeded`, `failed`, `by_match_kind`, `by_error_class`)
- `cap_exit_reason`, `turns`, `wall_ms`, `ttft_ms`, and `decode_tok_s`

## Adapter Options (`--ak key=value`)

| Option | Default | Purpose |
|---|---|---|
| `reasoning_effort` (alias `thinking`) | `high` | Thinking effort (`off`, `minimal`, `low`, `medium`, `high`, `xhigh`) |
| `max_turns` | `200` | Maximum turns per task |
| `local_bin` (or `ALEX_LOCAL_BIN`) | *(unset)* | Upload a local static Linux `alex` binary directly into the container |
| `install_channel` (or `ALEX_HARBOR_VERSION`) | `edge` | Release channel/tag for `install.sh` (`edge`, `stable`, `v0.5.0`) |
