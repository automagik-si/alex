# Harbor Benchmark Harness Adapter (`automagik-si/alex`)

Run model-controlled head-to-head evaluations comparing **`alex`** against **`codex`**, **`claude-code`**, and **`opencode`** on identical containers, models, and wall-clock budgets via [Harbor](https://github.com/laude-institute/harbor).

## Quickstart (Terminal-Bench 2.0)

```bash
uv tool install harbor

export ALEX_BASE_URL="https://llm.automagik.si/v1"
export ALEX_API_KEY="your-key"
export OPENAI_BASE_URL="$ALEX_BASE_URL"
export OPENAI_API_KEY="$ALEX_API_KEY"

# 1. Run `alex` via the prebuilt ~10 MiB static Rust binary (`edge` channel by default)
PYTHONPATH=. harbor run \
  --dataset terminal-bench@2.0 \
  --agent-import-path benchmarks.harbor.alex_agent:AlexHarnessAgent \
  --model openai/alex-eco \
  --n-concurrent 8 \
  --jobs-dir ./jobs/tb2-qwen4-alex

# 2. Run competitor baselines on the exact same model & dataset
for AGENT in codex claude-code opencode; do
  harbor run \
    --dataset terminal-bench@2.0 \
    --agent "$AGENT" \
    --model openai/alex-eco \
    --n-concurrent 8 \
    --jobs-dir "./jobs/tb2-qwen4-${AGENT}"
done
```

## Three-Column Control Protocol

To isolate pure harness quality without model-family bias, run every suite across:
1. **Open-Weight Control:** Identical `Qwen/Qwen4-35B-A3B` endpoint (`NVFP4 + Pure BF16 KV`) across all harnesses (`k >= 3` runs/task, paired significance + 95% CI).
2. **Frontier Control:** One neutral frontier model natively supported by all harnesses.
3. **Native-Model Reference:** Each competitor on its own native model as an honest ceiling reference.

## Harness Tax Telemetry Captured Automatically

`AlexHarnessAgent` reads `/tmp/alex-harbor-report.json` emitted by `alex run --output-json` and records into Harbor's `AgentContext`:
- `n_input_tokens`, `n_cache_tokens`, `n_output_tokens`
- `kv_cache_hit_pct` and `kv_thrash_turns` (non-compacted turns trailing predicted `(N - delta) / N` by `> 5 pp`)
- `edit_stats` (`attempts`, `succeeded`, `failed`, `by_match_kind`, `by_error_class`)
- `cap_exit_reason`, `turns`, `wall_ms`, `ttft_ms`, and `decode_tok_s`

## Environment Knobs

| Variable | Default | Purpose |
|---|---|---|
| `ALEX_HARBOR_VERSION` | `edge` | Channel or tag passed to `install.sh` (`edge`, `stable`, or `v0.5.0`) |
| `ALEX_THINKING` | `high` | Thinking effort (`off`, `low`, `high`, `xhigh`) |
| `ALEX_MAX_TURNS` | `120` | Max turns per task |
| `ALEX_BASE_URL` | `https://llm.automagik.si/v1` | OpenAI-compatible inference endpoint |
| `ALEX_API_KEY` | `$OPENAI_API_KEY` | Bearer API key |
| `ALEX_EXTRA_FLAGS` | *(empty)* | Additional flags forwarded to `alex run` |
