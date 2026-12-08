#!/usr/bin/env python3
"""Neutral Terminal-Bench 4 (Harbor 0.28+) job summarizer, Feature Audit & Alexandria receipt builder.

Reads one or more Harbor job directories and reports:
- Task resolve rate (`reward >= 1.0`), environment errors, and evaluated resolve rate
- Harness telemetry aggregates: KV cache hit rate, `kv_thrash_turns`, edit tiers, time split,
  retry incidents, recoveries, and token totals
- `--audit`: Feature Utilization Matrix (every tool/feature's adoption, success rate, wall time,
  and pass-rate correlation) + 4-Layer Root-Cause Classification (`L1_INFRA_ENV`,
  `L2_INFERENCE_ENGINE`, `L3_HARNESS_MECHANICS`, `L4_MODEL_CAPABILITY`)
- `--alexandria-receipt <path>`: Neutral, framing-compliant JSON receipt ready to contribute to
  `automagik-si/alexandria` (`intelligence-score/alex-bench.json`)

Usage:
    python3 benchmarks/harbor/summarize_tb4.py /path/to/job_dir [--audit] [--json out.json] [--alexandria-receipt rec.json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from benchmarks.harbor.final_answer_slop import (
        score_corpus as _score_slop_corpus,
        to_alex_bench_receipt as _to_slop_receipt,
    )
except ImportError:
    from final_answer_slop import (  # type: ignore[no-redef]
        score_corpus as _score_slop_corpus,
        to_alex_bench_receipt as _to_slop_receipt,
    )


def _percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    idx = max(0, min(len(s) - 1, int(round((p / 100.0) * (len(s) - 1)))))
    return s[idx]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _find_session_jsonl(trial_dir: Path) -> Path | None:
    direct = trial_dir / "agent" / "alex-session.jsonl"
    if direct.is_file():
        return direct
    cands = sorted((trial_dir / "agent").glob("sessions/**/*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
    return cands[0] if cands else None


def _analyze_session_features(sess_path: Path | None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "tools": {},
        "edit_match_kinds": Counter(),
        "edit_error_classes": Counter(),
        "events": Counter(),
        "thrash_causes": Counter(),
        "inline_png_turns": 0,
        "pty_used": False,
        "last_10_tools_ok": 0,
        "last_10_tools_total": 0,
    }
    if not sess_path or not sess_path.is_file():
        return out

    tool_rows: list[dict[str, Any]] = []
    for raw in sess_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        t = r.get("type")
        if t:
            out["events"][str(t)] += 1
        if t == "message":
            kv = r.get("kv_cache") or {}
            if kv.get("inline_images"):
                out["inline_png_turns"] += 1
            if kv.get("kv_thrash"):
                cause = (
                    "prefix_mutated"
                    if kv.get("prefix_mutated")
                    else ("header_changed" if kv.get("header_changed") else "server_or_eviction")
                )
                out["thrash_causes"][cause] += 1
            for blk in (r.get("message") or {}).get("content") or []:
                if isinstance(blk, dict) and blk.get("type") == "toolCall":
                    name = blk.get("name")
                    args = blk.get("arguments") or {}
                    if name == "bash_input" or (name == "bash" and isinstance(args, dict) and (args.get("pty") or args.get("background"))):
                        out["pty_used"] = True
        elif t == "tool_result":
            tool_rows.append(r)
            name = str(r.get("name") or "unknown")
            st = out["tools"].setdefault(name, {"calls": 0, "ok": 0, "errors": 0, "timeouts": 0, "wall_ms": 0})
            st["calls"] += 1
            if r.get("ok"):
                st["ok"] += 1
            else:
                st["errors"] += 1
            if r.get("timed_out"):
                st["timeouts"] += 1
            if isinstance(r.get("wall_ms"), int):
                st["wall_ms"] += r["wall_ms"]
            if name == "edit":
                if r.get("ok"):
                    out["edit_match_kinds"][str(r.get("match_kind") or "unknown")] += 1
                else:
                    out["edit_error_classes"][str(r.get("error_class") or "other")] += 1

    tail = tool_rows[-10:]
    out["last_10_tools_total"] = len(tail)
    out["last_10_tools_ok"] = sum(1 for r in tail if r.get("ok"))
    return out


def _classify_failure_layer(trial: dict[str, Any], rep: dict[str, Any], feat: dict[str, Any]) -> tuple[str, str]:
    if trial["passed"]:
        return ("PASS", "verified reward >= 1.0")

    exc = trial.get("exception_type")
    status = trial.get("status") or "unknown"
    inc = rep.get("incident_stats") or {}
    if exc or status in ("exception", "llm_error") or int(inc.get("fatal_incidents") or 0) > 0:
        reason = f"exception={exc}" if exc else f"status={status} fatal_incidents={inc.get('fatal_incidents', 0)}"
        return ("L1_INFRA_ENV", reason)

    thrash = int(trial.get("kv_thrash_turns") or 0)
    kv_hit = trial.get("kv_cache_hit_pct")
    tc = feat["thrash_causes"]
    prefix_mut = int(tc.get("prefix_mutated", 0))
    header_chg = int(tc.get("header_changed", 0))
    server_thrash = int(tc.get("server_or_eviction", 0))

    if prefix_mut > 0:
        return ("L3_HARNESS_MECHANICS", f"client prefix_mutated={prefix_mut}")

    if thrash >= 10 and isinstance(kv_hit, (int, float)) and kv_hit < 85.0 and prefix_mut == 0 and header_chg == 0:
        return ("L2_INFERENCE_ENGINE", f"kv_hit={kv_hit:.1f}% server_thrash={server_thrash or thrash}")

    es = rep.get("edit_stats") or {}
    edit_att = int(es.get("attempts") or 0)
    edit_fail = int(es.get("failed") or 0)
    bash_timeouts = int((feat["tools"].get("bash") or {}).get("timeouts") or 0)

    if status in ("spiral_exhausted", "empty_turn_exhausted", "length_resume_exhausted"):
        return ("L3_HARNESS_MECHANICS", f"recovery_cap={status}")
    if edit_att >= 5 and (edit_fail / edit_att) > 0.20:
        return ("L3_HARNESS_MECHANICS", f"high edit fail rate {edit_fail}/{edit_att}")
    if bash_timeouts >= 3:
        return ("L3_HARNESS_MECHANICS", f"bash_timeouts={bash_timeouts}")
    if status == "max_turns_reached":
        tail_ok = feat["last_10_tools_ok"]
        tail_tot = feat["last_10_tools_total"]
        if tail_tot >= 5 and tail_ok >= 7:
            return ("L3_OR_L4_TURN_CAP", f"max_turns_reached while active ({tail_ok}/{tail_tot} tail tools ok)")
        return ("L4_MODEL_CAPABILITY", f"max_turns_reached ({tail_ok}/{tail_tot} tail tools ok)")

    return ("L4_MODEL_CAPABILITY", f"clean run (status={status}, kv={kv_hit}%, edit_fail={edit_fail}/{edit_att})")


def _is_infra_or_env_failure(res: dict[str, Any], rep: dict[str, Any]) -> bool:
    """Return True only when a trial failed due to infra/env/LLM outage rather than model capability."""
    rewards = (res.get("verifier_result") or {}).get("rewards") or {}
    reward_val = rewards.get("reward")
    passed = isinstance(reward_val, (int, float)) and reward_val >= 1.0
    if passed:
        return False
    exc_info = res.get("exception_info") or {}
    exc_type = exc_info.get("exception_type") if isinstance(exc_info, dict) else None
    status = str(rep.get("status") or ("exception" if exc_type else "unknown"))
    inc = rep.get("incident_stats") or {}
    fatal_inc = int(inc.get("fatal_incidents") or 0) if isinstance(inc, dict) else 0
    return bool(exc_type) or status in ("exception", "llm_error", "unknown") or fatal_inc > 0 or reward_val is None


def summarize_jobs(
    job_dirs: list[Path],
    include_audit: bool = False,
    *,
    merge_retries: bool = False,
    allow_overwrite_completed: bool = False,
) -> dict[str, Any]:
    trials: list[dict[str, Any]] = []
    status_counts: Counter[str] = Counter()
    cap_counts: Counter[str] = Counter()
    exc_counts: Counter[str] = Counter()
    edit_totals: Counter[str] = Counter()
    edit_match_kinds: Counter[str] = Counter()
    edit_error_classes: Counter[str] = Counter()
    incident_totals: Counter[str] = Counter()
    incident_by_kind: Counter[str] = Counter()
    time_totals: Counter[str] = Counter()
    recovery_totals: Counter[str] = Counter()
    layer_counts: Counter[str] = Counter()
    thrash_cause_totals: Counter[str] = Counter()
    feature_usage: dict[str, dict[str, Any]] = {}
    kv_hits: list[float] = []
    wall_secs: list[float] = []
    turns_list: list[int] = []
    models_seen: Counter[str] = Counter()
    thinking_seen: Counter[str] = Counter()
    total_prompt = 0
    total_cached = 0
    total_completion = 0
    total_reasoning = 0
    total_thrash_turns = 0
    atif_count = 0
    single_window_passed = 0
    task_bench_records: list[dict[str, Any]] = []
    final_answers: list[str] = []
    op_economics: dict[str, dict[str, Any]] = {}
    measured_cost_usd = 0.0
    has_measured_cost = False
    measured_energy_wh = 0.0
    has_measured_energy = False
    kv_avoided_prefill_tokens = 0
    receipt_manifest: list[tuple[str, str]] = []
    superseded_infra_retries: list[dict[str, Any]] = []

    def bump_feature(name: str, *, calls: int, ok: int, errors: int, timeouts: int, wall_ms: int, passed: bool) -> None:
        row = feature_usage.setdefault(
            name,
            {"trials_used": 0, "trials_passed": 0, "calls": 0, "ok": 0, "errors": 0, "timeouts": 0, "wall_ms": 0},
        )
        row["trials_used"] += 1
        if passed:
            row["trials_passed"] += 1
        row["calls"] += calls
        row["ok"] += ok
        row["errors"] += errors
        row["timeouts"] += timeouts
        row["wall_ms"] += wall_ms

    # Collect trials first so optional `--merge-retries` deduplicates cleanly by task_name
    # BEFORE accumulating counts, tokens, receipt_sha256, economics, and Final-Answer Unslop!
    raw_entries: list[tuple[float, Path, str, Path, dict[str, Any], dict[str, Any], str]] = []
    for job_dir in job_dirs:
        if not job_dir.is_dir():
            continue
        prefix = f"{job_dir.name}/" if len(job_dirs) > 1 else ""
        for trial_dir in sorted(p for p in job_dir.iterdir() if p.is_dir()):
            res_path = trial_dir / "result.json"
            if not res_path.is_file():
                continue
            mtime = res_path.stat().st_mtime
            res = json.loads(res_path.read_text(encoding="utf-8"))
            rep_path = trial_dir / "agent" / "alex-report.json"
            rep: dict[str, Any] = {}
            if rep_path.is_file():
                rep = json.loads(rep_path.read_text(encoding="utf-8"))
            task_name = str(res.get("task_name") or trial_dir.name)
            raw_entries.append((mtime, trial_dir, prefix, res_path, res, rep, task_name))

    if merge_retries:
        # Sort globally across ALL job directories chronologically by result.json mtime so
        # CLI argument ordering never misclassifies a newer retry as older than an infra failure.
        raw_entries.sort(key=lambda item: (item[0], item[2], item[1].name))
        selected_by_task: dict[str, tuple[float, Path, str, Path, dict[str, Any], dict[str, Any], str]] = {}
        task_order: list[str] = []
        for entry in raw_entries:
            _mtime, trial_dir, prefix, _res_path, res, rep, task_name = entry
            if task_name in selected_by_task:
                _, prev_dir, prev_prefix, _, prev_res, prev_rep, _ = selected_by_task[task_name]
                if not allow_overwrite_completed and not _is_infra_or_env_failure(prev_res, prev_rep):
                    prev_status = prev_rep.get("status") or "unknown"
                    raise ValueError(
                        f"Refusing to overwrite non-infra completed trial for task `{task_name}` "
                        f"({prev_prefix}{prev_dir.name}, status={prev_status}); pass "
                        "--allow-overwrite-completed only for intentional replacement runs."
                    )
                prev_exc = (prev_res.get("exception_info") or {}).get("exception_type")
                superseded_infra_retries.append(
                    {
                        "task_name": task_name,
                        "previous_trial": f"{prev_prefix}{prev_dir.name}",
                        "previous_status": str(prev_rep.get("status") or ("exception" if prev_exc else "unknown")),
                        "previous_exception_type": prev_exc,
                        "replaced_by_trial": f"{prefix}{trial_dir.name}",
                    }
                )
            else:
                task_order.append(task_name)
            selected_by_task[task_name] = entry
        active_entries = [selected_by_task[t] for t in task_order]
    else:
        active_entries = raw_entries

    for _mtime, trial_dir, prefix, res_path, res, rep, _task_name in active_entries:
        receipt_manifest.append((f"{prefix}{trial_dir.name}/result.json", _sha256_file(res_path)))

        rep_path = trial_dir / "agent" / "alex-report.json"
        if rep_path.is_file():
            receipt_manifest.append((f"{prefix}{trial_dir.name}/agent/alex-report.json", _sha256_file(rep_path)))

        traj_path = trial_dir / "agent" / "trajectory.json"
        has_atif = traj_path.is_file()
        if has_atif:
            atif_count += 1
            receipt_manifest.append((f"{prefix}{trial_dir.name}/agent/trajectory.json", _sha256_file(traj_path)))

        if rep.get("model"):
            models_seen[str(rep["model"])] += 1
        if rep.get("thinking"):
            thinking_seen[str(rep["thinking"])] += 1

        rewards = (res.get("verifier_result") or {}).get("rewards") or {}
        reward_val = rewards.get("reward")
        passed = isinstance(reward_val, (int, float)) and reward_val >= 1.0

        exc_info = res.get("exception_info") or {}
        exc_type = exc_info.get("exception_type") if isinstance(exc_info, dict) else None
        if exc_type:
            exc_counts[str(exc_type)] += 1

        st = str(rep.get("status") or ("exception" if exc_type else "unknown"))
        status_counts[st] += 1
        cap = rep.get("cap_exit_reason")
        if cap:
            cap_counts[str(cap)] += 1

        kv = rep.get("kv_cache_hit_pct")
        if isinstance(kv, (int, float)):
            kv_hits.append(float(kv))
        thrash = rep.get("kv_thrash_turns")
        if isinstance(thrash, int):
            total_thrash_turns += thrash

        wall_ms = rep.get("wall_ms")
        if isinstance(wall_ms, (int, float)):
            wall_secs.append(float(wall_ms) / 1000.0)
        turns = rep.get("turns")
        if isinstance(turns, int):
            turns_list.append(turns)

        usage = rep.get("usage") or {}
        total_prompt += int(usage.get("prompt_tokens") or 0)
        total_cached += int(usage.get("cached_tokens") or 0)
        total_completion += int(usage.get("completion_tokens") or 0)
        total_reasoning += int(usage.get("reasoning_tokens") or 0)

        es = rep.get("edit_stats")
        if isinstance(es, dict):
            for k in ("attempts", "succeeded", "failed"):
                if isinstance(es.get(k), int):
                    edit_totals[k] += es[k]
            for k, v in (es.get("by_match_kind") or {}).items():
                if isinstance(v, int):
                    edit_match_kinds[k] += v
            for k, v in (es.get("by_error_class") or {}).items():
                if isinstance(v, int):
                    edit_error_classes[k] += v

        tb = rep.get("time_breakdown")
        if isinstance(tb, dict):
            for k, v in tb.items():
                if isinstance(v, int):
                    time_totals[k] += v

        inc = rep.get("incident_stats")
        if isinstance(inc, dict):
            for k in ("total_retries", "recovered_turns", "fatal_incidents", "total_outage_ms"):
                v = inc.get(k)
                if isinstance(v, int):
                    incident_totals[k] += v
            for k, v in (inc.get("by_kind") or {}).items():
                if isinstance(v, int):
                    incident_by_kind[k] += v

        rec = rep.get("recovery_stats")
        if isinstance(rec, dict):
            for k, v in rec.items():
                if isinstance(v, int):
                    recovery_totals[k] += v

        sw_flag = rep.get("single_window_solved")
        if sw_flag is None:
            compactions_in_trial = int((rec or {}).get("compactions") or 0) if isinstance(rec, dict) else 0
            sw_flag = passed and compactions_in_trial == 0
        if passed and sw_flag:
            single_window_passed += 1

        tb_rows = rep.get("task_bench")
        if isinstance(tb_rows, list):
            for row in tb_rows:
                if isinstance(row, dict):
                    task_bench_records.append(row)

        fa = rep.get("final_answer")
        if isinstance(fa, str) and fa.strip():
            final_answers.append(fa)

        econ = rep.get("economics")
        if isinstance(econ, dict):
            if isinstance(econ.get("total_cost_usd"), (int, float)):
                measured_cost_usd += float(econ["total_cost_usd"])
                has_measured_cost = True
            if isinstance(econ.get("total_energy_wh"), (int, float)):
                measured_energy_wh += float(econ["total_energy_wh"])
                has_measured_energy = True
            kv_avoided_prefill_tokens += int(econ.get("kv_cache_avoided_prefill_tokens") or 0)
            for op_name, op_stat in (econ.get("by_operation") or {}).items():
                if not isinstance(op_stat, dict):
                    continue
                agg = op_economics.setdefault(
                    str(op_name),
                    {
                        "calls": 0,
                        "wall_ms": 0,
                        "output_bytes": 0,
                        "injected_tokens": 0,
                        "carried_kv_token_turns": 0,
                        "attributed_cost_usd": 0.0,
                        "attributed_energy_wh": 0.0,
                        "_has_cost": False,
                        "_has_wh": False,
                    },
                )
                agg["calls"] += int(op_stat.get("calls") or 0)
                agg["wall_ms"] += int(op_stat.get("wall_ms") or 0)
                agg["output_bytes"] += int(op_stat.get("output_bytes") or 0)
                agg["injected_tokens"] += int(op_stat.get("injected_tokens") or 0)
                agg["carried_kv_token_turns"] += int(op_stat.get("carried_kv_token_turns") or 0)
                if isinstance(op_stat.get("attributed_cost_usd"), (int, float)):
                    agg["attributed_cost_usd"] += float(op_stat["attributed_cost_usd"])
                    agg["_has_cost"] = True
                if isinstance(op_stat.get("attributed_energy_wh"), (int, float)):
                    agg["attributed_energy_wh"] += float(op_stat["attributed_energy_wh"])
                    agg["_has_wh"] = True

        trial_row: dict[str, Any] = {
            "trial": f"{prefix}{trial_dir.name}",
            "task_name": res.get("task_name") or trial_dir.name,
            "passed": passed,
            "reward": reward_val,
            "exception_type": exc_type,
            "status": st,
            "cap_exit_reason": cap,
            "turns": turns,
            "wall_s": round(wall_ms / 1000.0, 1) if isinstance(wall_ms, (int, float)) else None,
            "kv_cache_hit_pct": round(kv, 2) if isinstance(kv, (int, float)) else None,
            "kv_thrash_turns": thrash,
            "has_atif": has_atif,
        }

        if include_audit:
            feat = _analyze_session_features(_find_session_jsonl(trial_dir))
            thrash_cause_totals.update(feat["thrash_causes"])
            for tname, tstat in feat["tools"].items():
                bump_feature(
                    f"tool:{tname}",
                    calls=tstat["calls"],
                    ok=tstat["ok"],
                    errors=tstat["errors"],
                    timeouts=tstat["timeouts"],
                    wall_ms=tstat["wall_ms"],
                    passed=passed,
                )
            if feat["pty_used"]:
                bump_feature("feature:pty_interactive", calls=1, ok=1, errors=0, timeouts=0, wall_ms=0, passed=passed)
            for ev_name, label in (
                ("compaction", "feature:stage2_compaction"),
                ("turn_recovery", "feature:turn_recovery"),
                ("stuck_hint", "feature:stuck_hint"),
                ("verification_reminder", "feature:verification_reminder"),
                ("llm_retry_incident", "feature:retry_incident"),
            ):
                cnt = int(feat["events"].get(ev_name, 0))
                if cnt > 0:
                    bump_feature(label, calls=cnt, ok=cnt, errors=0, timeouts=0, wall_ms=0, passed=passed)

            layer, layer_reason = _classify_failure_layer(trial_row, rep, feat)
            layer_counts[layer] += 1
            trial_row["root_cause_layer"] = layer
            trial_row["root_cause_reason"] = layer_reason

        trials.append(trial_row)

    manifest_hasher = hashlib.sha256()
    for rel, digest in sorted(receipt_manifest):
        manifest_hasher.update(f"{digest}  {rel}\n".encode("utf-8"))

    total = len(trials)
    passed_n = sum(1 for t in trials if t["passed"])
    env_error_n = sum(1 for t in trials if t["exception_type"] and t["status"] == "exception")
    evaluated_n = total - env_error_n
    weighted_kv = (100.0 * total_cached / total_prompt) if total_prompt > 0 else None

    task_bench_summary = _aggregate_task_bench(task_bench_records)
    total_op_weight = sum(
        (v["injected_tokens"] + v["carried_kv_token_turns"] * 0.1) for v in op_economics.values()
    )
    economics_by_op_clean: dict[str, dict[str, Any]] = {}
    for op_name, v in sorted(
        op_economics.items(),
        key=lambda kv: -(kv[1]["injected_tokens"] + kv[1]["carried_kv_token_turns"] * 0.1),
    ):
        w = v["injected_tokens"] + v["carried_kv_token_turns"] * 0.1
        row_out: dict[str, Any] = {
            "calls": v["calls"],
            "wall_ms": v["wall_ms"],
            "output_bytes": v["output_bytes"],
            "injected_tokens": v["injected_tokens"],
            "carried_kv_token_turns": v["carried_kv_token_turns"],
            "context_share_pct": round(100.0 * w / total_op_weight, 2) if total_op_weight > 0 else 0.0,
        }
        if v["_has_cost"]:
            row_out["attributed_cost_usd"] = round(v["attributed_cost_usd"], 6)
        if v["_has_wh"]:
            row_out["attributed_energy_wh"] = round(v["attributed_energy_wh"], 4)
        economics_by_op_clean[op_name] = row_out

    economics_summary: dict[str, Any] = {
        "total_cost_usd": round(measured_cost_usd, 6) if has_measured_cost else None,
        "total_energy_wh": round(measured_energy_wh, 4) if has_measured_energy else None,
        "kv_cache_avoided_prefill_tokens": kv_avoided_prefill_tokens,
        "by_operation": economics_by_op_clean,
    }

    top_model_seen = max(models_seen.items(), key=lambda kv: kv[1])[0] if models_seen else "unknown"
    final_answer_slop_receipt: dict[str, Any] | None = None
    if final_answers:
        slop_corpus_summary = _score_slop_corpus(
            final_answers,
            expected_language="latin",
            allow_structured=True,
        )
        final_answer_slop_receipt = _to_slop_receipt(
            slop_corpus_summary,
            suite="terminal_bench_4",
            model=top_model_seen,
        )

    result: dict[str, Any] = {
        "job_dirs": [str(d.resolve()) for d in job_dirs],
        "models": dict(models_seen),
        "reasoning_efforts": dict(thinking_seen),
        "total_trials": total,
        "passed": passed_n,
        "single_window_passed": single_window_passed,
        "resolve_rate_pct": round(100.0 * passed_n / total, 2) if total else 0.0,
        "env_errors": env_error_n,
        "evaluated_trials": evaluated_n,
        "evaluated_resolve_rate_pct": round(100.0 * passed_n / evaluated_n, 2) if evaluated_n else 0.0,
        "atif_trajectories": atif_count,
        "kv_cache": {
            "weighted_hit_pct": round(weighted_kv, 2) if weighted_kv is not None else None,
            "mean_trial_hit_pct": round(statistics.mean(kv_hits), 2) if kv_hits else None,
            "median_trial_hit_pct": round(statistics.median(kv_hits), 2) if kv_hits else None,
            "total_thrash_turns": total_thrash_turns,
        },
        "latency_and_turns": {
            "wall_s_p50": round(_percentile(wall_secs, 50) or 0.0, 1) if wall_secs else None,
            "wall_s_p95": round(_percentile(wall_secs, 95) or 0.0, 1) if wall_secs else None,
            "turns_mean": round(statistics.mean(turns_list), 1) if turns_list else None,
            "turns_median": round(statistics.median(turns_list), 1) if turns_list else None,
        },
        "tokens": {
            "prompt": total_prompt,
            "cached": total_cached,
            "completion": total_completion,
            "reasoning": total_reasoning,
        },
        "status_counts": dict(status_counts),
        "cap_exit_reasons": dict(cap_counts),
        "exception_counts": dict(exc_counts),
        "edit_stats_totals": {
            **dict(edit_totals),
            **({"by_match_kind": dict(edit_match_kinds)} if edit_match_kinds else {}),
            **({"by_error_class": dict(edit_error_classes)} if edit_error_classes else {}),
        },
        "time_breakdown_ms": dict(time_totals),
        "incident_stats_totals": {**dict(incident_totals), "by_kind": dict(incident_by_kind)} if incident_totals else {},
        "recovery_stats_totals": dict(recovery_totals),
        "task_bench": task_bench_summary,
        "economics": economics_summary,
        "final_answer_slop": final_answer_slop_receipt,
        "receipt_sha256": manifest_hasher.hexdigest(),
        "receipt_files_hashed": len(receipt_manifest),
        "superseded_infra_retries": superseded_infra_retries,
        "trials": trials,
    }
    if include_audit:
        result["audit"] = {
            "root_cause_layers": dict(layer_counts),
            "kv_thrash_causes": dict(thrash_cause_totals),
            "feature_utilization": dict(sorted(feature_usage.items())),
        }
    return result


def _aggregate_task_bench(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Build privacy-scrubbed aggregate `Task Bench` metrics grouped by `task_type`."""
    if not records:
        return {"total_tasks": 0, "by_task_type": {}}

    by_type_raw: dict[str, list[dict[str, Any]]] = {}
    for rec in records:
        tt = str(rec.get("task_type") or "standard")
        by_type_raw.setdefault(tt, []).append(rec)

    def summarize_group(rows: list[dict[str, Any]]) -> dict[str, Any]:
        n = len(rows)
        ok_n = sum(1 for r in rows if r.get("ok"))
        mut_n = sum(1 for r in rows if r.get("mutated_workspace"))
        wall_s = [float(r.get("wall_ms") or 0) / 1000.0 for r in rows]
        turns = [int(r.get("turns") or 0) for r in rows]
        peak_ctx = [int(r.get("peak_ctx_tokens") or 0) for r in rows]
        p_tok = sum(int(r.get("prompt_tokens") or 0) for r in rows)
        c_tok = sum(int(r.get("cached_tokens") or 0) for r in rows)
        out_tok = sum(int(r.get("completion_tokens") or 0) for r in rows)
        models = Counter(str(r.get("worker_model") or "unknown") for r in rows)
        exits = Counter(str(r.get("exit_reason") or "unknown") for r in rows)
        return {
            "tasks": n,
            "ok": ok_n,
            "ok_pct": round(100.0 * ok_n / n, 2) if n else 0.0,
            "mutated_workspace": mut_n,
            "wall_s_mean": round(statistics.mean(wall_s), 2) if wall_s else 0.0,
            "turns_mean": round(statistics.mean(turns), 2) if turns else 0.0,
            "peak_ctx_mean": round(statistics.mean(peak_ctx), 1) if peak_ctx else 0.0,
            "prompt_tokens": p_tok,
            "cached_tokens": c_tok,
            "completion_tokens": out_tok,
            "kv_hit_pct": round(100.0 * c_tok / p_tok, 2) if p_tok > 0 else None,
            "worker_models": dict(models),
            "exit_reasons": dict(exits),
        }

    overall = summarize_group(records)
    return {
        "total_tasks": len(records),
        "overall": overall,
        "by_task_type": {k: summarize_group(v) for k, v in sorted(by_type_raw.items())},
    }


def _git_short_sha() -> str | None:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=Path(__file__).resolve().parent,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or None
    except Exception:
        return None


def build_alexandria_receipt(
    summary: dict[str, Any],
    *,
    dataset: str,
    harness_version: str,
    routing_mode: str = "gateway",
) -> dict[str, Any]:
    """Build a canonical `bench_receipt_v1` v2.0 Alexandria `alex-bench.json` receipt.

    Aligned with `plugins/bench/src/receipt.rs` (`alex bench verify-receipt` fail-closed gate):
    - Top-level `test_type: "harbor_tb4"`, `scorer_id`, `scorer_version`, `trace_sha256` (64-hex),
      `routing_mode`, `alex_bench_model`, `eligible`, and non-compensable `critical_vetoes`.
    - Zero raw prompts/completions/reasoning/secrets/private IPs; token counters use unambiguous
      `prompt_tokens`/`completion_tokens` keys so they never trip raw-text key filters.
    """
    edit = summary.get("edit_stats_totals") or {}
    att = int(edit.get("attempts") or 0)
    ok = int(edit.get("succeeded") or 0)
    models_map = summary.get("models") or {}
    top_model = max(models_map.items(), key=lambda kv: kv[1])[0] if models_map else "unknown"
    top_effort = (
        max((summary.get("reasoning_efforts") or {}).items(), key=lambda kv: kv[1])[0]
        if summary.get("reasoning_efforts")
        else "high"
    )

    critical_vetoes: list[dict[str, str]] = []
    total_trials = int(summary.get("total_trials") or 0)
    if total_trials == 0:
        critical_vetoes.append({"id": "empty_run", "detail": "zero Harbor trials found"})
    if len(models_map) > 1:
        critical_vetoes.append(
            {
                "id": "mixed_models",
                "detail": f"refusing to mix multiple model aliases in one eligible receipt: {sorted(models_map.keys())}",
            }
        )
    attributed_trials = sum(int(v) for v in models_map.values())
    if total_trials > 0 and (top_model == "unknown" or attributed_trials < total_trials):
        missing_n = total_trials - attributed_trials
        critical_vetoes.append(
            {
                "id": "missing_model_pin",
                "detail": f"{missing_n}/{total_trials} trials lack immutable model attribution",
            }
        )

    trials_list = summary.get("trials") or []
    status_counts = summary.get("status_counts") or {}
    llm_error_n = int(status_counts.get("llm_error") or 0)
    env_errors_n = int(summary.get("env_errors") or 0)
    exc_trials_n = sum(1 for t in trials_list if t.get("exception_type"))
    missing_reward_n = sum(1 for t in trials_list if t.get("reward") is None)
    unknown_status_n = int(status_counts.get("unknown") or 0)
    fatal_incidents_n = int((summary.get("incident_stats_totals") or {}).get("fatal_incidents") or 0)
    if (
        env_errors_n > 0
        or exc_trials_n > 0
        or missing_reward_n > 0
        or llm_error_n > 0
        or unknown_status_n > 0
        or fatal_incidents_n > 0
    ):
        critical_vetoes.append(
            {
                "id": "unresolved_infra_errors",
                "detail": (
                    f"env_errors={env_errors_n}, exceptions={exc_trials_n}, "
                    f"missing_reward={missing_reward_n}, llm_error={llm_error_n}, "
                    f"unknown_status={unknown_status_n}, fatal_incidents={fatal_incidents_n}; "
                    "retry infra failures and merge cleanly"
                ),
            }
        )

    raw_tokens = summary.get("tokens") or {}
    safe_tokens = {
        "prompt_tokens": int(raw_tokens.get("prompt") or 0),
        "cached_tokens": int(raw_tokens.get("cached") or 0),
        "completion_tokens": int(raw_tokens.get("completion") or 0),
        "reasoning_tokens": int(raw_tokens.get("reasoning") or 0),
    }
    now = datetime.now(timezone.utc)
    provenance: dict[str, Any] = {
        "atif_trajectories": summary["atif_trajectories"],
        "receipt_files_hashed": summary["receipt_files_hashed"],
        "receipt_sha256": summary["receipt_sha256"],
    }
    if summary.get("superseded_infra_retries"):
        provenance["superseded_infra_retries"] = summary["superseded_infra_retries"]

    return {
        "schema_version": "2.0",
        "test_type": "harbor_tb4",
        "scorer_id": "alex-bench.harbor-tb4",
        "scorer_version": harness_version,
        "suite": dataset,
        "routing_mode": routing_mode,
        "alex_bench_model": top_model,
        "harness_version": harness_version,
        "eligible": len(critical_vetoes) == 0,
        "critical_vetoes": critical_vetoes,
        "trace_sha256": summary["receipt_sha256"],
        "measured_utc_ms": int(now.timestamp() * 1000),
        "pillar": "terminal_bench_4",
        "evidence_tag": "live_verified",
        "recorded_at_utc": now.isoformat(),
        "dataset": dataset,
        "harness": {
            "name": "alex",
            "repo": "https://github.com/automagik-si/alex",
            "version": harness_version,
            "commit": _git_short_sha(),
        },
        "model_alias": top_model,
        "reasoning_effort": top_effort,
        "results": {
            "passed": summary["passed"],
            "evaluated_trials": summary["evaluated_trials"],
            "total_trials": summary["total_trials"],
            "env_errors": summary["env_errors"],
            "resolve_rate_pct": summary["resolve_rate_pct"],
            "evaluated_resolve_rate_pct": summary["evaluated_resolve_rate_pct"],
        },
        "efficiency": {
            "kv_cache_weighted_hit_pct": summary["kv_cache"]["weighted_hit_pct"],
            "kv_thrash_turns": summary["kv_cache"]["total_thrash_turns"],
            "edit_success_pct": round(100.0 * ok / att, 2) if att else None,
            "single_window_passed": summary.get("single_window_passed", 0),
            "wall_s_p50": summary["latency_and_turns"]["wall_s_p50"],
            "turns_median": summary["latency_and_turns"]["turns_median"],
            "tokens": safe_tokens,
            "time_breakdown_ms": summary["time_breakdown_ms"],
        },
        "task_bench": summary.get("task_bench") or {"total_tasks": 0, "by_task_type": {}},
        "economics": summary.get("economics") or {},
        "final_answer_slop": summary.get("final_answer_slop"),
        "provenance": provenance,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize Harbor Terminal-Bench 4 job(s) with optional feature audit.")
    parser.add_argument("job_dirs", nargs="+", type=Path, help="Path(s) to Harbor job directory")
    parser.add_argument("--audit", action="store_true", help="Print Feature Utilization Matrix & 4-Layer root-cause audit")
    parser.add_argument(
        "--merge-retries",
        action="store_true",
        help="Deduplicate by task_name chronologically across job dirs (only replacing infra/env/llm_error trials)",
    )
    parser.add_argument(
        "--allow-overwrite-completed",
        action="store_true",
        help="With --merge-retries, allow replacing non-infra completed trials (disabled by default to prevent cherry-picking)",
    )
    parser.add_argument("--json", dest="json_out", type=Path, default=None, help="Optional full JSON summary output path")
    parser.add_argument(
        "--alexandria-receipt",
        dest="alexandria_out",
        type=Path,
        default=None,
        help="Optional neutral Alexandria bench_receipt_v1 v2.0 receipt output path",
    )
    parser.add_argument("--dataset", default="terminal-bench/terminal-bench@4", help="Dataset identifier for receipt")
    parser.add_argument("--harness-version", default="0.5.0", help="Alex harness version for receipt")
    parser.add_argument(
        "--routing-mode",
        default="gateway",
        help="Routing mode recorded in bench_receipt_v1 v2.0 (e.g. gateway, direct)",
    )
    args = parser.parse_args()

    summary = summarize_jobs(
        args.job_dirs,
        include_audit=args.audit,
        merge_retries=args.merge_retries,
        allow_overwrite_completed=args.allow_overwrite_completed,
    )
    if args.json_out:
        args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if args.alexandria_out:
        receipt = build_alexandria_receipt(
            summary,
            dataset=args.dataset,
            harness_version=args.harness_version,
            routing_mode=args.routing_mode,
        )
        args.alexandria_out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(
            f"Alexandria v2.0: {args.alexandria_out} "
            f"(eligible={receipt['eligible']}, vetoes={len(receipt['critical_vetoes'])}, "
            f"trace_sha256={receipt['trace_sha256'][:12]}...)"
        )

    print(f"Jobs:            {', '.join(summary['job_dirs'])}")
    print(
        f"Score:           {summary['passed']}/{summary['total_trials']} "
        f"({summary['resolve_rate_pct']:.2f}%)"
        + (
            f" | evaluated {summary['passed']}/{summary['evaluated_trials']} "
            f"({summary['evaluated_resolve_rate_pct']:.2f}%, {summary['env_errors']} env errors)"
            if summary["env_errors"]
            else ""
        )
    )
    kv = summary["kv_cache"]
    print(
        f"KV Cache:        weighted={kv['weighted_hit_pct']}% "
        f"mean={kv['mean_trial_hit_pct']}% median={kv['median_trial_hit_pct']}% "
        f"thrash_turns={kv['total_thrash_turns']}"
    )
    lt = summary["latency_and_turns"]
    print(
        f"Latency/Turns:   wall_p50={lt['wall_s_p50']}s wall_p95={lt['wall_s_p95']}s "
        f"turns_mean={lt['turns_mean']} turns_median={lt['turns_median']}"
    )
    tok = summary["tokens"]
    print(
        f"Tokens:          prompt={tok['prompt']:,} cached={tok['cached']:,} "
        f"completion={tok['completion']:,} reasoning={tok['reasoning']:,}"
    )
    print(f"Statuses:        {summary['status_counts']}")
    if summary["cap_exit_reasons"]:
        print(f"Cap Exits:       {summary['cap_exit_reasons']}")
    if summary["exception_counts"]:
        print(f"Exceptions:      {summary['exception_counts']}")
    if summary["edit_stats_totals"]:
        print(f"Edit Stats:      {summary['edit_stats_totals']}")
    if summary["time_breakdown_ms"]:
        tb = summary["time_breakdown_ms"]
        print(
            f"Time Split:      llm={tb.get('llm_wall_ms', 0)/1000:.1f}s "
            f"tools={tb.get('tool_wall_ms', 0)/1000:.1f}s "
            f"compact={tb.get('compaction_wall_ms', 0)/1000:.1f}s "
            f"outage={tb.get('retry_outage_ms', 0)/1000:.1f}s"
        )
    if summary["incident_stats_totals"]:
        print(f"Incidents:       {summary['incident_stats_totals']}")
    if summary["recovery_stats_totals"]:
        print(f"Recoveries:      {summary['recovery_stats_totals']}")
    fas = summary.get("final_answer_slop")
    if isinstance(fas, dict):
        m = fas.get("metrics") or {}
        print(
            f"Final-Answer:    unslop={m.get('unslop_score')}/100 "
            f"slop_idx={m.get('slop_index')} em_dash/1k={m.get('em_dashes_per_1k')} "
            f"opener_H={m.get('opener_entropy_norm')} 3gram_reuse={m.get('cross_prompt_trigram_reuse_rate')} "
            f"script_leaks={m.get('unexpected_script_leak_count')} (n={fas.get('responses_scored')})"
        )
    print(
        f"ATIF / Receipt:  {summary['atif_trajectories']}/{summary['total_trials']} ATIF | "
        f"sha256={summary['receipt_sha256']} ({summary['receipt_files_hashed']} files)"
    )

    if args.audit and "audit" in summary:
        aud = summary["audit"]
        print("\n4-Layer Root-Cause Attribution:")
        for k, v in sorted(aud["root_cause_layers"].items()):
            print(f"  {k:26s} {v}")
        if aud["kv_thrash_causes"]:
            print(f"KV Thrash Causes: {aud['kv_thrash_causes']}")
        print("\nFeature Utilization Matrix:")
        print(f"  {'Feature':30s} {'Trials':>7s} {'Calls':>7s} {'OK%':>7s} {'Timeouts':>8s} {'Wall(s)':>9s}")
        for fname, fstat in aud["feature_utilization"].items():
            calls = fstat["calls"]
            ok_pct = (100.0 * fstat["ok"] / calls) if calls else 0.0
            print(
                f"  {fname:30s} {fstat['trials_used']:>7d} {calls:>7d} {ok_pct:>6.1f}% "
                f"{fstat['timeouts']:>8d} {fstat['wall_ms']/1000.0:>9.1f}"
            )
        tb_agg = summary.get("task_bench") or {}
        if tb_agg.get("total_tasks", 0) > 0:
            print("\nTask Bench (Disposable Subagent Telemetry by task_type):")
            print(f"  {'Task Type':20s} {'Tasks':>6s} {'OK%':>7s} {'Turns':>6s} {'Wall(s)':>8s} {'KV%':>7s} {'PeakCtx':>9s}")
            for ttype, tstat in tb_agg.get("by_task_type", {}).items():
                kv_s = f"{tstat['kv_hit_pct']:.1f}%" if tstat.get("kv_hit_pct") is not None else "n/a"
                print(
                    f"  {ttype:20s} {tstat['tasks']:>6d} {tstat['ok_pct']:>6.1f}% "
                    f"{tstat['turns_mean']:>6.1f} {tstat['wall_s_mean']:>8.1f} {kv_s:>7s} {tstat['peak_ctx_mean']:>9.0f}"
                )
        econ_agg = summary.get("economics") or {}
        if econ_agg.get("by_operation"):
            print("\nOperation Economics & Sustainability Breakdown:")
            if econ_agg.get("total_cost_usd") is not None or econ_agg.get("total_energy_wh") is not None:
                print(
                    f"  Measured Totals: cost=${econ_agg.get('total_cost_usd')} "
                    f"energy={econ_agg.get('total_energy_wh')} Wh "
                    f"kv_avoided_prefill={econ_agg.get('kv_cache_avoided_prefill_tokens', 0):,} tok"
                )
            print(f"  {'Operation':16s} {'Calls':>7s} {'InjectTok':>11s} {'KVTokTurns':>12s} {'Share%':>7s} {'USD':>10s} {'Wh':>9s}")
            for oname, ostat in econ_agg["by_operation"].items():
                usd_s = f"${ostat['attributed_cost_usd']:.5f}" if "attributed_cost_usd" in ostat else "n/a"
                wh_s = f"{ostat['attributed_energy_wh']:.3f}" if "attributed_energy_wh" in ostat else "n/a"
                print(
                    f"  {oname:16s} {ostat['calls']:>7d} {ostat['injected_tokens']:>11,d} "
                    f"{ostat['carried_kv_token_turns']:>12,d} {ostat['context_share_pct']:>6.1f}% {usd_s:>10s} {wh_s:>9s}"
                )

    print("\nPer-trial breakdown:")
    for t in summary["trials"]:
        mark = "PASS" if t["passed"] else ("ENV!" if t["exception_type"] else "FAIL")
        extra = f" [{t['root_cause_layer']}: {t['root_cause_reason']}]" if "root_cause_layer" in t else ""
        print(
            f"  [{mark}] {t['task_name']:42s} status={t['status']:18s} "
            f"turns={str(t['turns']):>4s} wall={str(t['wall_s']):>6s}s "
            f"kv={str(t['kv_cache_hit_pct']):>6s}% thrash={t['kv_thrash_turns']}{extra}"
        )


if __name__ == "__main__":
    main()
