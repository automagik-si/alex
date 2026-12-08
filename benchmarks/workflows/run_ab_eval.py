#!/usr/bin/env python3
"""Controlled A/B benchmark runner for RFC 0002 tasks & dynamic workflows.

Compares `vanilla` (clean workspace, zero .alex/{tasks,workflows} files) against
`treatment` (identical workspace + exactly ONE candidate installed into
`.alex/tasks/<name>.md` or `.alex/workflows/<name>.js`) across k >= 3 paired runs
on the exact same model, base URL, and scoring command.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
CANDIDATES_DIR = REPO_ROOT / "benchmarks" / "workflows" / "candidates"


def candidate_source(kind: str, name: str) -> Path:
    if kind == "task":
        p = CANDIDATES_DIR / "tasks" / f"{name}.md"
    elif kind == "workflow":
        p = CANDIDATES_DIR / "workflows" / f"{name}.js"
    else:
        raise ValueError(f"unsupported candidate kind: {kind!r}")
    if not p.is_file():
        raise FileNotFoundError(f"candidate not found: {p}")
    return p


def materialize_workspace(fixture_dir: Path | None, dst: Path, kind: str | None, candidate: Path | None) -> None:
    if fixture_dir is not None and fixture_dir.exists():
        shutil.copytree(fixture_dir, dst, dirs_exist_ok=True)
    else:
        dst.mkdir(parents=True, exist_ok=True)
    if kind and candidate:
        sub = "tasks" if kind == "task" else "workflows"
        target_dir = dst / ".alex" / sub
        target_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(candidate, target_dir / candidate.name)


def run_single_trial(
    *,
    alex_bin: Path,
    workflow_bin: Path,
    base_url: str,
    model: str,
    thinking: str,
    max_turns: int,
    workspace: Path,
    prompt: str,
    score_cmd: str | None,
    timeout_sec: int,
) -> dict[str, Any]:
    report_path = workspace.parent / f"{workspace.name}-report.json"
    env = os.environ.copy()
    env["ALEX_WORKFLOW_BIN"] = str(workflow_bin)
    env["ALEX_WORKFLOWS_DIR"] = str(workspace.parent / "empty-global-workflows")
    env["ALEX_TASKS_DIR"] = str(workspace.parent / "empty-global-tasks")

    cmd = [
        str(alex_bin),
        "run",
        "--model",
        model,
        "--base-url",
        base_url,
        "--thinking",
        thinking,
        "--max-turns",
        str(max_turns),
        "--output-json",
        str(report_path),
        "-p",
        prompt,
    ]
    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(workspace),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_sec,
    )
    wall_ms = int((time.monotonic() - t0) * 1000)

    report: dict[str, Any] = {}
    if report_path.is_file():
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except Exception:
            report = {}

    passed = proc.returncode == 0 and report.get("status") == "completed"
    score_stdout = ""
    if score_cmd:
        sc = subprocess.run(
            ["bash", "-lc", score_cmd],
            cwd=str(workspace),
            env={**env, "ALEX_REPORT_JSON": str(report_path)},
            capture_output=True,
            text=True,
            timeout=120,
        )
        passed = sc.returncode == 0
        score_stdout = (sc.stdout + "\n" + sc.stderr).strip()[-600:]

    usage = report.get("usage") or {}
    return {
        "passed": bool(passed),
        "status": report.get("status", f"rc={proc.returncode}"),
        "wall_ms": report.get("wall_ms", wall_ms),
        "turns": report.get("turns", 0),
        "prompt_tokens": usage.get("prompt_tokens", 0),
        "cached_tokens": usage.get("cached_tokens", 0),
        "completion_tokens": usage.get("completion_tokens", 0),
        "kv_hit_pct": report.get("kv_hit_pct"),
        "subagent_count": len(report.get("task_bench") or []),
        "score_output": score_stdout,
    }


def summarize_arm(trials: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(trials)
    if n == 0:
        return {"n": 0, "pass_rate": 0.0}
    pass_rate = sum(1 for t in trials if t["passed"]) / n
    walls = [t["wall_ms"] for t in trials]
    toks = [t["prompt_tokens"] + t["completion_tokens"] for t in trials]
    kvs = [t["kv_hit_pct"] for t in trials if isinstance(t.get("kv_hit_pct"), (int, float))]
    return {
        "n": n,
        "passed": sum(1 for t in trials if t["passed"]),
        "pass_rate": round(pass_rate, 4),
        "median_wall_ms": int(statistics.median(walls)),
        "median_total_tokens": int(statistics.median(toks)),
        "median_kv_hit_pct": round(statistics.median(kvs), 2) if kvs else None,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="RFC 0002 controlled A/B evaluator for Alex tasks & workflows.")
    ap.add_argument("--alex-bin", required=True, type=Path)
    ap.add_argument("--workflow-bin", required=True, type=Path)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--model", default="alex-bench-nvfp4")
    ap.add_argument("--thinking", default="high")
    ap.add_argument("--max-turns", type=int, default=80)
    ap.add_argument("--kind", choices=["task", "workflow"], required=True)
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--suite", required=True, type=Path, help="JSON list of {id, prompt, treatment_prompt?, fixture_dir?, score_cmd?}")
    ap.add_argument("--k", type=int, default=3, help="Paired trials per case per arm (RFC 0002 requires k>=3)")
    ap.add_argument("--timeout-sec", type=int, default=900)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    cand_path = candidate_source(args.kind, args.candidate)
    cases = json.loads(args.suite.read_text(encoding="utf-8"))
    if not isinstance(cases, list) or not cases:
        raise SystemExit("suite JSON must be a non-empty list of cases")

    vanilla_trials: list[dict[str, Any]] = []
    treatment_trials: list[dict[str, Any]] = []

    for case in cases:
        fixture = Path(case["fixture_dir"]) if case.get("fixture_dir") else None
        base_prompt = case["prompt"]
        treat_prompt = case.get("treatment_prompt") or base_prompt
        score_cmd = case.get("score_cmd")
        for rep in range(args.k):
            with tempfile.TemporaryDirectory(prefix=f"alex-ab-{args.candidate}-{case['id']}-{rep}-") as td:
                root = Path(td)
                ws_v = root / "vanilla"
                materialize_workspace(fixture, ws_v, None, None)
                res_v = run_single_trial(
                    alex_bin=args.alex_bin,
                    workflow_bin=args.workflow_bin,
                    base_url=args.base_url,
                    model=args.model,
                    thinking=args.thinking,
                    max_turns=args.max_turns,
                    workspace=ws_v,
                    prompt=base_prompt,
                    score_cmd=score_cmd,
                    timeout_sec=args.timeout_sec,
                )
                res_v["case_id"] = case["id"]
                res_v["rep"] = rep
                vanilla_trials.append(res_v)

                ws_t = root / "treatment"
                materialize_workspace(fixture, ws_t, args.kind, cand_path)
                res_t = run_single_trial(
                    alex_bin=args.alex_bin,
                    workflow_bin=args.workflow_bin,
                    base_url=args.base_url,
                    model=args.model,
                    thinking=args.thinking,
                    max_turns=args.max_turns,
                    workspace=ws_t,
                    prompt=treat_prompt,
                    score_cmd=score_cmd,
                    timeout_sec=args.timeout_sec,
                )
                res_t["case_id"] = case["id"]
                res_t["rep"] = rep
                treatment_trials.append(res_t)

    v_sum = summarize_arm(vanilla_trials)
    t_sum = summarize_arm(treatment_trials)
    delta_pass = round(t_sum["pass_rate"] - v_sum["pass_rate"], 4)
    verdict = "PROMOTE" if delta_pass > 0 else ("KILL" if delta_pass < 0 else "TIE_REVIEW")

    payload = {
        "candidate": args.candidate,
        "kind": args.kind,
        "model": args.model,
        "k": args.k,
        "verdict": verdict,
        "delta_pass_rate": delta_pass,
        "vanilla": v_sum,
        "treatment": t_sum,
        "trials": {
            "vanilla": vanilla_trials,
            "treatment": treatment_trials,
        },
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"candidate": args.candidate, "verdict": verdict, "delta_pass_rate": delta_pass, "vanilla": v_sum, "treatment": t_sum}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
