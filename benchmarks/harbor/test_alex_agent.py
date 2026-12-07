"""Unit tests for the Harbor 0.28+ `AlexHarnessAgent` adapter and ATIF exporter."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from harbor.models.trajectories import Trajectory

from benchmarks.harbor.alex_agent import AlexHarnessAgent, convert_alex_session_to_atif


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
        assert validated.steps[2].metrics is not None
        assert validated.steps[2].metrics.cached_tokens == 1240
        assert validated.final_metrics is not None
        assert validated.final_metrics.total_cached_tokens == 1240


def test_agent_instantiation_and_options() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        agent = AlexHarnessAgent(
            logs_dir=Path(tmp),
            model_name="openai/alex-swarm",
            reasoning_effort="xhigh",
            max_turns=250,
        )
        assert agent.name() == "alex"
        assert agent._resolved_model() == "alex-swarm"
        assert agent._resolved_thinking() == "xhigh"
        assert agent._resolved_max_turns() == 250
        assert agent.parse_version("alex 0.5.0\n") == "0.5.0"


if __name__ == "__main__":
    test_atif_conversion_produces_valid_harbor_trajectory()
    test_agent_instantiation_and_options()
    print("OK: all Harbor 0.28+ AlexHarnessAgent ATIF tests passed")
