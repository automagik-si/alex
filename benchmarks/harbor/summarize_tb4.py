#!/usr/bin/env python3
"""Neutral Terminal-Bench 4 (Harbor 0.28+) job summarizer & SHA-256 receipt builder.

Reads a Harbor job directory (e.g. `~/jobs/tb4-full-nvfp4/run1`) and reports:
- Task resolve rate (`reward >= 1.0`), errored / environment-blocked count, and runnable resolve rate
- Harness telemetry aggregates: KV cache hit rate, `kv_thrash_turns`, edit match/failure stats,
  exit/cap reasons, turns, wall-clock P50/P95, and token totals
- Deterministic SHA-256 receipt digest over trial results, reports, and ATIF trajectories

Usage:
    python3 benchmarks/harbor/summarize_tb4.py /path/to/job_dir [--json /path/to/receipt.json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
from collections import Counter
from pathlib import Path
from typing import Any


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


def summarize_job(job_dir: Path) -> dict[str, Any]:
    trials: list[dict[str, Any]] = []
    status_counts: Counter[str] = Counter()
    cap_counts: Counter[str] = Counter()
    exc_counts: Counter[str] = Counter()
    edit_totals: Counter[str] = Counter()
    incident_totals: Counter[str] = Counter()
    incident_by_kind: Counter[str] = Counter()
    time_totals: Counter[str] = Counter()
    recovery_totals: Counter[str] = Counter()
    kv_hits: list[float] = []
    wall_secs: list[float] = []
    turns_list: list[int] = []
    total_prompt = 0
    total_cached = 0
    total_completion = 0
    total_reasoning = 0
    total_thrash_turns = 0
    atif_count = 0
    receipt_manifest: list[tuple[str, str]] = []

    for trial_dir in sorted(p for p in job_dir.iterdir() if p.is_dir()):
        res_path = trial_dir / "result.json"
        if not res_path.is_file():
            continue
        res = json.loads(res_path.read_text(encoding="utf-8"))
        receipt_manifest.append((f"{trial_dir.name}/result.json", _sha256_file(res_path)))

        rep_path = trial_dir / "agent" / "alex-report.json"
        rep: dict[str, Any] = {}
        if rep_path.is_file():
            rep = json.loads(rep_path.read_text(encoding="utf-8"))
            receipt_manifest.append((f"{trial_dir.name}/agent/alex-report.json", _sha256_file(rep_path)))

        traj_path = trial_dir / "agent" / "trajectory.json"
        has_atif = traj_path.is_file()
        if has_atif:
            atif_count += 1
            receipt_manifest.append((f"{trial_dir.name}/agent/trajectory.json", _sha256_file(traj_path)))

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
            for k, v in es.items():
                if isinstance(v, int):
                    edit_totals[k] += v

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

        trials.append(
            {
                "trial": trial_dir.name,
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
        )

    manifest_hasher = hashlib.sha256()
    for rel, digest in sorted(receipt_manifest):
        manifest_hasher.update(f"{digest}  {rel}\n".encode("utf-8"))

    total = len(trials)
    passed_n = sum(1 for t in trials if t["passed"])
    env_error_n = sum(
        1
        for t in trials
        if t["exception_type"] and t["status"] == "exception"
    )
    evaluated_n = total - env_error_n
    weighted_kv = (100.0 * total_cached / total_prompt) if total_prompt > 0 else None

    return {
        "job_dir": str(job_dir.resolve()),
        "total_trials": total,
        "passed": passed_n,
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
        "edit_stats_totals": dict(edit_totals),
        "time_breakdown_ms": dict(time_totals),
        "incident_stats_totals": {**dict(incident_totals), "by_kind": dict(incident_by_kind)} if incident_totals else {},
        "recovery_stats_totals": dict(recovery_totals),
        "receipt_sha256": manifest_hasher.hexdigest(),
        "receipt_files_hashed": len(receipt_manifest),
        "trials": trials,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize a Harbor Terminal-Bench 4 job directory.")
    parser.add_argument("job_dir", type=Path, help="Path to Harbor job directory")
    parser.add_argument("--json", dest="json_out", type=Path, default=None, help="Optional JSON receipt output path")
    args = parser.parse_args()

    summary = summarize_job(args.job_dir)
    if args.json_out:
        args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print(f"Job:             {summary['job_dir']}")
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
    print(
        f"ATIF / Receipt:  {summary['atif_trajectories']}/{summary['total_trials']} ATIF | "
        f"sha256={summary['receipt_sha256']} ({summary['receipt_files_hashed']} files)"
    )
    print("\nPer-trial breakdown:")
    for t in summary["trials"]:
        mark = "PASS" if t["passed"] else ("ENV!" if t["exception_type"] else "FAIL")
        print(
            f"  [{mark}] {t['task_name']:42s} status={t['status']:18s} "
            f"turns={str(t['turns']):>4s} wall={str(t['wall_s']):>6s}s "
            f"kv={str(t['kv_cache_hit_pct']):>6s}% thrash={t['kv_thrash_turns']}"
        )


if __name__ == "__main__":
    main()
