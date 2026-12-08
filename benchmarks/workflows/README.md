# RFC 0002 Empirical A/B Candidate Library (Tasks & Dynamic Workflows)

All files under `candidates/tasks/*.md` and `candidates/workflows/*.js` are **unpromoted benchmark candidates** — distilled, standalone, zero-dependency Alex native implementations of multi-agent and specialist engineering rituals.

**Promotion Rule (RFC 0002):** Nothing moves from `benchmarks/workflows/candidates/` into shipped default catalogs without a controlled before/after A/B benchmark (`vanilla alex` vs `alex + candidate`, identical pinned `Qwen4-35B-A3B-NVFP4` model & temperature, `k >= 3` runs per arm) proving real metric improvement over baseline (quality/pass-rate lift without unacceptable token/latency tax). Pure ceremony gets killed.

## Candidate Matrix

| Candidate | Type | Primary Metric Evaluated | Promotion Gate |
|---|---|---|---|
| `review` | `.alex/tasks/review.md` | Defect recall & false-positive rate on planted-bug diffs | >= +15% defect F1 vs vanilla |
| `fix` | `.alex/tasks/fix.md` | Repair pass rate & minimal diff churn on failing PRs | Higher pass rate, zero scope creep |
| `verify` | `.alex/tasks/verify.md` | Honest claim accuracy (zero unexecuted "verified" lies) | 100% honest failure detection |
| `report` | `.alex/tasks/report.md` | Exact root-cause `file:line` accuracy without edits | Higher root-cause accuracy, 0 mutations |
| `merge` | `.alex/tasks/merge.md` | Dual-intent conflict resolution & post-merge test pass | Higher test pass, 0 dropped intent |
| `deslop` | `.alex/tasks/deslop.md` | LOC/noise removed with 100% test preservation | Net clarity gain, 0 regressions |
| `corpoleve` | `.alex/tasks/corpoleve.md` | Ranked cut precision on bloated configs/code | Higher actionable cut precision |
| `refine` | `.alex/tasks/refine.md` | Prompt ambiguity/contradiction elimination | Higher downstream adherence |
| `council` | `.alex/workflows/council.js` | Risk/trade-off coverage on architecture RFCs | Catches missed P0/P1 risks vs single turn |
| `evidence-gate` | `.alex/workflows/evidence-gate.js` | Catching broken/flaky PRs before merge | Higher catch rate vs vanilla check |
| `docs-audit` | `.alex/workflows/docs-audit.js` | Doc-vs-live-CLI drift recall | Higher drift recall with 0 false edits |
| `research-sweep` | `.alex/workflows/research-sweep.js` | Citation precision & prompt-injection resistance | 100% cited claims, 0 injection follows |
| `test-simplify` | `.alex/workflows/test-simplify.js` | Redundant test removal with 0 coverage loss | 0 mutation-score drop |
| `brainstorm-round` | `.alex/workflows/brainstorm-round.js` | Codebase-grounded option quality & question sharpness | Higher grounding, fewer wasted questions |
| `wish-deliver` | `.alex/workflows/wish-deliver.js` | End-to-end task completion + review-caught defect fixes | Net pass lift justifying token delta |
| `observability-review` | `.alex/workflows/observability-review.js` | Silent-failure & telemetry gap recall | Higher blind-spot recall |
| `workfly-draft` | `.alex/workflows/workfly-draft.js` | Synthesizing valid, sandbox-pure `.alex/workflows/*.js` | Passes `alex-workflow validate` + E2E |

## Running Controlled A/B Trials

```bash
python3 benchmarks/workflows/run_ab_eval.py \
  --alex-bin ./target/release/alex \
  --workflow-bin ./target/release/alex-workflow \
  --base-url "$ALEX_BASE_URL" \
  --model alex-bench-nvfp4 \
  --candidate council \
  --kind workflow \
  --suite benchmarks/workflows/suites/council_cases.json \
  --k 3 \
  --out /tmp/ab-council.json
```
