#!/usr/bin/env python3
"""Zero-dependency tests for TB4 receipt v2.0 parity, honest retry merging, and `alex-bench verify-receipt`."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.harbor.summarize_tb4 import build_alexandria_receipt, summarize_jobs  # noqa: E402


def _write_trial(
    job_dir: Path,
    trial_name: str,
    *,
    task_name: str,
    reward: float | None,
    status: str = "completed",
    model: str | None = "alex-bench-nvfp4",
    exception_type: str | None = None,
    final_answer: str = "Verified implementation and unit tests.",
    mtime: float | None = None,
) -> None:
    td = job_dir / trial_name
    (td / "agent").mkdir(parents=True, exist_ok=True)
    res: dict[str, object] = {"task_name": task_name}
    if reward is not None:
        res["verifier_result"] = {"rewards": {"reward": reward}}
    if exception_type is not None:
        res["exception_info"] = {"exception_type": exception_type}
    res_path = td / "result.json"
    res_path.write_text(json.dumps(res), encoding="utf-8")
    if mtime is not None:
        os.utime(res_path, (mtime, mtime))
    rep: dict[str, object] = {
        "status": status,
        "thinking": "high",
        "turns": 4,
        "wall_ms": 5000,
        "final_answer": final_answer,
        "single_window_solved": True,
        "kv_cache_hit_pct": 97.5,
        "kv_thrash_turns": 0,
        "usage": {
            "prompt_tokens": 2000,
            "cached_tokens": 1950,
            "completion_tokens": 120,
            "reasoning_tokens": 80,
        },
    }
    if model is not None:
        rep["model"] = model
    (td / "agent" / "alex-report.json").write_text(json.dumps(rep), encoding="utf-8")


class TestSummarizeTb4ReceiptV2(unittest.TestCase):
    def test_merge_retries_combines_cpu_retry_and_gpu_jobs_cleanly_and_passes_rust_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cpu_job = root / "cpu63"
            retry_job = root / "cpu-retry"
            gpu_job = root / "gpu3"

            _write_trial(cpu_job, "t1__a", task_name="task-alpha", reward=1.0)
            _write_trial(
                cpu_job,
                "t2__a",
                task_name="ks-solver-cpp",
                reward=0.0,
                status="llm_error",
                final_answer="",
            )
            _write_trial(
                retry_job,
                "t2__b",
                task_name="ks-solver-cpp",
                reward=1.0,
                status="completed",
                final_answer="Compiled C++ solver and verified exact accuracy across all test cases.",
            )
            _write_trial(
                gpu_job,
                "t3__a",
                task_name="fp8-rmsnorm-gemm",
                reward=1.0,
                status="completed",
                final_answer="Implemented fused kernel and checked numerical parity.",
            )

            summary = summarize_jobs([cpu_job, retry_job, gpu_job], include_audit=True, merge_retries=True)
            self.assertEqual(summary["total_trials"], 3)
            self.assertEqual(summary["passed"], 3)
            self.assertEqual(summary["resolve_rate_pct"], 100.0)
            self.assertEqual(len(summary["superseded_infra_retries"]), 1)
            self.assertEqual(summary["superseded_infra_retries"][0]["task_name"], "ks-solver-cpp")
            self.assertEqual(summary["superseded_infra_retries"][0]["previous_status"], "llm_error")

            receipt = build_alexandria_receipt(
                summary,
                dataset="terminal-bench/terminal-bench@4",
                harness_version="0.5.0",
                routing_mode="gateway",
            )
            self.assertEqual(receipt["schema_version"], "2.0")
            self.assertEqual(receipt["test_type"], "harbor_tb4")
            self.assertEqual(receipt["scorer_id"], "alex-bench.harbor-tb4")
            self.assertEqual(receipt["alex_bench_model"], "alex-bench-nvfp4")
            self.assertEqual(receipt["routing_mode"], "gateway")
            self.assertTrue(receipt["eligible"])
            self.assertEqual(receipt["critical_vetoes"], [])
            self.assertEqual(len(receipt["trace_sha256"]), 64)
            self.assertIn("prompt_tokens", receipt["efficiency"]["tokens"])
            self.assertNotIn("prompt", receipt["efficiency"]["tokens"])
            self.assertNotIn("completion", receipt["efficiency"]["tokens"])
            self.assertEqual(len(receipt["provenance"]["superseded_infra_retries"]), 1)

            # Cross-language check: if `ALEX_BENCH_BIN` is set (or built in target/ or ~/.alex/plugins),
            # verify the emitted receipt directly through Rust's fail-closed `alex-bench verify-receipt`!
            bench_bin = os.environ.get("ALEX_BENCH_BIN")
            if bench_bin:
                self.assertTrue(Path(bench_bin).is_file(), f"ALEX_BENCH_BIN does not exist: {bench_bin}")
            else:
                for cand in (
                    REPO_ROOT / "target" / "debug" / "alex-bench",
                    REPO_ROOT / "target" / "release" / "alex-bench",
                    Path.home() / ".alex" / "plugins" / "alex-bench",
                ):
                    if cand.is_file():
                        bench_bin = str(cand)
                        break
            if bench_bin:
                rec_path = root / "tb4-receipt.json"
                rec_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
                proc = subprocess.run(
                    [bench_bin, "verify-receipt", str(rec_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"alex-bench verify-receipt rejected TB4 receipt:\nstdout={proc.stdout}\nstderr={proc.stderr}",
                )
                # Negative gate check: injecting a private IP or raw prompt MUST fail closed!
                bad_receipt = dict(receipt)
                bad_receipt["routing_mode"] = "http://192.168.1.42:8000/v1"
                bad_path = root / "bad-receipt.json"
                bad_path.write_text(json.dumps(bad_receipt, indent=2) + "\n", encoding="utf-8")
                bad_proc = subprocess.run(
                    [bench_bin, "verify-receipt", str(bad_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(bad_proc.returncode, 0, "verify-receipt must reject private IPv4 leaks")

    def test_merge_retries_refuses_to_cherry_pick_completed_model_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            j1 = root / "j1"
            j2 = root / "j2"
            _write_trial(j1, "a1", task_name="hard-task", reward=0.0, status="completed")
            _write_trial(j2, "a2", task_name="hard-task", reward=1.0, status="completed")

            with self.assertRaisesRegex(ValueError, "non-infra completed trial"):
                summarize_jobs([j1, j2], merge_retries=True)

    def test_critical_vetoes_flag_mixed_models_and_unresolved_llm_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            j1 = root / "mixed"
            _write_trial(j1, "t1", task_name="task-a", reward=1.0, model="alex-bench-nvfp4")
            _write_trial(j1, "t2", task_name="task-b", reward=0.0, status="llm_error", model="alex-bench-flint")

            summary = summarize_jobs([j1])
            receipt = build_alexandria_receipt(
                summary,
                dataset="terminal-bench/terminal-bench@4",
                harness_version="0.5.0",
            )
            self.assertFalse(receipt["eligible"])
            veto_ids = {v["id"] for v in receipt["critical_vetoes"]}
            self.assertIn("mixed_models", veto_ids)
            self.assertIn("unresolved_infra_errors", veto_ids)

    def test_merge_retries_sorts_chronologically_across_job_dirs_regardless_of_cli_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old_job = root / "cpu63"
            new_retry = root / "retry1"
            _write_trial(
                old_job,
                "t1__old",
                task_name="ks-solver-cpp",
                reward=0.0,
                status="llm_error",
                mtime=1_700_000_100.0,
            )
            _write_trial(
                new_retry,
                "t1__new",
                task_name="ks-solver-cpp",
                reward=1.0,
                status="completed",
                mtime=1_700_000_900.0,
            )
            # Pass newer retry directory BEFORE older failure directory on CLI!
            summary = summarize_jobs([new_retry, old_job], merge_retries=True)
            self.assertEqual(summary["total_trials"], 1)
            self.assertEqual(summary["passed"], 1)
            self.assertEqual(len(summary["superseded_infra_retries"]), 1)

    def test_vetoes_verifier_exception_and_partial_missing_model_attribution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            j1 = root / "partial"
            # Trial 1: completed report, but VerifierTimeoutError with reward=None!
            _write_trial(
                j1,
                "t1",
                task_name="task-a",
                reward=None,
                status="completed",
                model="alex-bench-nvfp4",
                exception_type="VerifierTimeoutError",
            )
            # Trial 2: missing model attribution!
            _write_trial(
                j1,
                "t2",
                task_name="task-b",
                reward=1.0,
                status="completed",
                model=None,
            )
            summary = summarize_jobs([j1])
            receipt = build_alexandria_receipt(
                summary,
                dataset="terminal-bench/terminal-bench@4",
                harness_version="0.5.0",
            )
            self.assertFalse(receipt["eligible"])
            veto_ids = {v["id"] for v in receipt["critical_vetoes"]}
            self.assertIn("unresolved_infra_errors", veto_ids)
            self.assertIn("missing_model_pin", veto_ids)


if __name__ == "__main__":
    unittest.main()
