"""Unit tests for the Harbor 0.28+ `AlexHarnessAgent` adapter and ATIF exporter."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from harbor.models.agent.context import AgentContext
from harbor.models.trajectories import Trajectory

from benchmarks.harbor.alex_agent import AlexHarnessAgent, convert_alex_session_to_atif
from benchmarks.harbor.summarize_tb4 import build_alexandria_receipt, summarize_jobs


def test_atif_conversion_produces_valid_harbor_trajectory() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        session_path = root / "run-1.jsonl"
        records = [
            {
                "type": "session_meta",
                "ts_utc_ms": 1796615000000,
                "run_id": "tb4-smoke-1",
                "model": "alex-swarm",
                "thinking": "high",
            },
            {
                "type": "message",
                "ts_utc_ms": 1796615001000,
                "turn": 1,
                "finish_reason": "tool_calls",
                "kv_cache": {
                    "prompt_tokens": 1200,
                    "cached_tokens": 0,
                    "kv_hit_pct": 0.0,
                    "compacted_before_turn": False,
                    "kv_thrash": False,
                },
                "message": {
                    "role": "assistant",
                    "reasoning_content": "Inspect the directory first.",
                    "content": [
                        {"type": "thinking", "thinking": "Inspect the directory first."},
                        {
                            "type": "toolCall",
                            "id": "c1",
                            "name": "bash",
                            "arguments": {"command": "ls -la"},
                        },
                    ],
                    "usage": {"input": 1200, "cacheRead": 0, "output": 45},
                },
            },
            {
                "type": "tool_result",
                "ts_utc_ms": 1796615001200,
                "turn": 1,
                "tool_call_id": "c1",
                "name": "bash",
                "ok": True,
                "output_bytes": 128,
                "wall_ms": 42,
                "exit_code": 0,
                "output_preview": "exit_code=0\nREADME.md",
            },
            {
                "type": "message",
                "ts_utc_ms": 1796615002000,
                "turn": 2,
                "finish_reason": "stop",
                "kv_cache": {
                    "prompt_tokens": 1350,
                    "cached_tokens": 1240,
                    "kv_hit_pct": 91.85,
                    "predicted_kv_hit_pct": 92.22,
                    "compacted_before_turn": False,
                    "kv_thrash": False,
                },
                "message": {
                    "role": "assistant",
                    "reasoning_content": "Verified output cleanly.",
                    "content": [{"type": "text", "text": "Task completed."}],
                    "usage": {"input": 110, "cacheRead": 1240, "output": 20},
                },
            },
        ]
        session_path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

        report = {
            "run_id": "tb4-smoke-1",
            "status": "completed",
            "model": "alex-swarm",
            "thinking": "high",
            "turns": 2,
            "wall_ms": 2000,
            "kv_cache_hit_pct": 48.6,
            "kv_thrash_turns": 0,
            "usage": {"prompt_tokens": 2550, "cached_tokens": 1240, "completion_tokens": 65},
        }
        traj = convert_alex_session_to_atif(
            session_path,
            report=report,
            instruction="Solve the Terminal-Bench 4 task.",
            agent_version="0.5.0",
        )
        assert traj is not None
        validated = Trajectory.model_validate(traj.to_json_dict())
        assert validated.session_id == "tb4-smoke-1"
        assert validated.agent.name == "alex"
        assert validated.agent.version == "0.5.0"
        assert len(validated.steps) == 3
        assert validated.steps[0].source == "user"
        assert validated.steps[1].tool_calls is not None
        assert validated.steps[1].tool_calls[0].function_name == "bash"
        assert validated.steps[1].observation is not None
        assert validated.steps[1].observation.results[0].source_call_id == "c1"
        obs_text = validated.steps[1].observation.results[0].content or ""
        assert "42ms" in obs_text and "exit=0" in obs_text and "README.md" in obs_text
        assert validated.steps[2].metrics is not None
        assert validated.steps[2].metrics.cached_tokens == 1240
        assert validated.final_metrics is not None
        assert validated.final_metrics.total_cached_tokens == 1240


def test_agent_instantiation_and_options() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        default_agent = AlexHarnessAgent(logs_dir=Path(tmp))
        assert default_agent._resolved_model() == "alex"
        assert default_agent._resolved_max_turns() == 400
        assert not default_agent._resolved_fast()

        agent = AlexHarnessAgent(
            logs_dir=Path(tmp),
            model_name="openai/alex",
            reasoning_effort="xhigh",
            max_turns=0,
            fast=True,
        )
        assert agent.name() == "alex"
        assert agent._resolved_model() == "alex"
        assert agent._resolved_thinking() == "xhigh"
        assert agent._resolved_max_turns() == 0
        assert agent._resolved_fast()
        assert agent.parse_version("alex 0.5.0\n") == "0.5.0"


def test_post_run_populates_metadata_and_recovers_bind_mounted_sessions() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        logs_dir = Path(tmp)
        sess_dir = logs_dir / "sessions" / "-app"
        sess_dir.mkdir(parents=True)
        sess_file = sess_dir / "run-timeout.jsonl"
        sess_file.write_text(
            "\n".join(
                json.dumps(r)
                for r in (
                    {"type": "session_meta", "run_id": "r-partial", "model": "alex-bench-nvfp4", "thinking": "high"},
                    {
                        "type": "message",
                        "turn": 1,
                        "finish_reason": "tool_calls",
                        "kv_cache": {"prompt_tokens": 500, "cached_tokens": 250, "kv_hit_pct": 50.0},
                        "message": {
                            "role": "assistant",
                            "content": [{"type": "text", "text": "Inspecting workspace"}],
                            "usage": {"input": 250, "cacheRead": 250, "output": 30},
                        },
                    },
                )
            )
            + "\n",
            encoding="utf-8",
        )

        # Case 1: partial timeout (no alex-report.json yet) -> recovers trajectory & token totals from sessions/
        agent = AlexHarnessAgent(logs_dir=logs_dir, model_name="openai/alex-bench-nvfp4")
        ctx = AgentContext()
        agent.populate_context_post_run(ctx)
        assert (logs_dir / "trajectory.json").is_file()
        assert ctx.n_input_tokens == 500
        assert ctx.n_cache_tokens == 250
        assert ctx.n_output_tokens == 30
        assert agent.convert_trajectory(logs_dir) is not None

        # Case 2: normal completion with alex-report.json -> initializes context.metadata["alex_report"]!
        (logs_dir / "alex-report.json").write_text(
            json.dumps(
                {
                    "status": "completed",
                    "turns": 4,
                    "wall_ms": 12000,
                    "single_window_solved": True,
                    "peak_context_tokens": 2000,
                    "peak_context_pct": 1.53,
                    "kv_cache_hit_pct": 98.4,
                    "kv_thrash_turns": 0,
                    "usage": {"prompt_tokens": 2000, "cached_tokens": 1800, "completion_tokens": 120},
                    "task_bench": [
                        {
                            "task_id": "explore",
                            "task_type": "standard",
                            "worker_model": "alex-swarm",
                            "ok": True,
                            "wall_ms": 1500,
                            "turns": 2,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        ctx2 = AgentContext()
        assert ctx2.metadata is None
        agent.populate_context_post_run(ctx2)
        assert ctx2.metadata is not None
        assert ctx2.metadata["alex_report"]["kv_cache_hit_pct"] == 98.4
        assert ctx2.metadata["alex_report"]["single_window_solved"] is True
        assert len(ctx2.metadata["alex_report"]["task_bench"]) == 1
        assert ctx2.n_input_tokens == 2000
        assert ctx2.n_cache_tokens == 1800


def test_summarize_tb4_emits_canonical_data_driven_final_answer_slop_receipt() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        job = Path(tmp) / "job1"
        for idx, ans in enumerate(
            (
                "Updated `src/solver.py` to fix the boundary clamp. Verified with `pytest -q` (12 passed).",
                "Built the release binary and confirmed SHA-256 matches the expected manifest.",
                "Configured the database migration and validated schema parity across all tables.",
            ),
            start=1,
        ):
            td = job / f"trial-{idx}"
            (td / "agent").mkdir(parents=True)
            (td / "result.json").write_text(
                json.dumps({"task_name": f"task-{idx}", "verifier_result": {"rewards": {"reward": 1.0}}}),
                encoding="utf-8",
            )
            (td / "agent" / "alex-report.json").write_text(
                json.dumps(
                    {
                        "status": "completed",
                        "model": "alex",
                        "thinking": "high",
                        "turns": 3,
                        "wall_ms": 4000,
                        "final_answer": ans,
                        "single_window_solved": True,
                        "kv_cache_hit_pct": 96.0,
                        "kv_thrash_turns": 0,
                        "usage": {"prompt_tokens": 1000, "cached_tokens": 960, "completion_tokens": 80},
                    }
                ),
                encoding="utf-8",
            )
        summary = summarize_jobs([job], include_audit=True)
        receipt = build_alexandria_receipt(summary, dataset="terminal-bench/terminal-bench@4", harness_version="0.5.0")
        fas = receipt["final_answer_slop"]
        assert fas is not None
        assert fas["spec_sha256"] == "59d6005fa6afdcc8c746aa38a5dd3ce66cd54ca1068d362035fe6c8ed5ba943a"
        assert fas["responses_scored"] == 3
        assert fas["metrics"]["unslop_score"] >= 80.0
        assert fas["metrics"]["em_dashes_per_1k"] == 0.0
        assert fas["metrics"]["unexpected_script_leak_count"] == 0


if __name__ == "__main__":
    test_atif_conversion_produces_valid_harbor_trajectory()
    test_agent_instantiation_and_options()
    test_post_run_populates_metadata_and_recovers_bind_mounted_sessions()
    test_summarize_tb4_emits_canonical_data_driven_final_answer_slop_receipt()
    print("OK: all Harbor 0.28+ AlexHarnessAgent ATIF & Final-Answer Unslop tests passed")
