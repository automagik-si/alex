"""Unit tests for the Harbor 0.28+ `AlexHarnessAgent` adapter and ATIF exporter."""

from __future__ import annotations

import asyncio
import json
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from harbor.models.agent.context import AgentContext
from harbor.models.task.config import MCPServerConfig
from harbor.models.trajectories import Trajectory

from benchmarks.harbor.alex_agent import (
    AlexHarnessAgent,
    convert_alex_session_to_atif,
    normalize_alex_mcp_server_name,
)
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


@dataclass
class _FakeExecResult:
    return_code: int = 0
    stdout: str = ""
    stderr: str = ""


class _FakeEnvironment:
    """Minimal async Harbor BaseEnvironment stub capturing uploads and exec calls."""

    def __init__(self, *, native_skills: bool = True, skill_files: dict[str, str] | None = None) -> None:
        self.default_user: str | None = None
        self.native_skills = native_skills
        self.skill_files = skill_files or {}
        self.uploads: list[tuple[Path, str]] = []
        self.exec_calls: list[dict[str, Any]] = []

    async def upload_file(self, source_path: Path | str, target_path: str) -> None:
        self.uploads.append((Path(source_path), target_path))

    async def download_file(self, source_path: str, target_path: Path | str) -> None:
        raise FileNotFoundError(source_path)

    async def exec(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_sec: int | None = None,
        user: str | int | None = None,
    ) -> _FakeExecResult:
        self.exec_calls.append(
            {"command": command, "cwd": cwd, "env": dict(env) if env else None, "user": user}
        )
        if "alex help run env" in command:
            if self.native_skills:
                return _FakeExecResult(
                    return_code=0,
                    stdout="skills/<name>/SKILL.md      global Agent Skills ($ALEX_SKILLS_DIR)\n",
                )
            return _FakeExecResult(return_code=0, stdout="tasks/<name>.md ($ALEX_TASKS_DIR)\n")
        if "find -L " in command and "SKILL.md" in command:
            return _FakeExecResult(
                return_code=0,
                stdout="\n".join(sorted(self.skill_files.keys())) + ("\n" if self.skill_files else ""),
            )
        if command.startswith("head -c 8192 "):
            for path, content in self.skill_files.items():
                if path in command:
                    return _FakeExecResult(return_code=0, stdout=content)
            return _FakeExecResult(return_code=1, stdout="")
        if "alex --version" in command:
            return _FakeExecResult(return_code=0, stdout="alex 0.5.1\n")
        return _FakeExecResult(return_code=0, stdout="")


def test_capabilities_declare_skills_mcp_servers_and_http_headers() -> None:
    caps = AlexHarnessAgent.capabilities
    assert caps.base_url is True
    assert caps.reasoning_effort is True
    assert caps.atif is True
    assert caps.skills is True
    assert caps.mcp_servers is True
    assert caps.mcp_http_headers is True

    with tempfile.TemporaryDirectory() as tmp:
        agent = AlexHarnessAgent(
            logs_dir=Path(tmp),
            skills_dir="/skills",
            mcp_servers=[
                MCPServerConfig(
                    name="claims-server",
                    transport="sse",
                    url="http://mcp-claims:8000/sse",
                    headers={"Authorization": "Bearer ${CLAIMS_API_KEY}"},
                )
            ],
            extra_env={"CLAIMS_API_KEY": "tok-123"},
        )
        assert agent.capabilities.skills is True
        assert agent.capabilities.mcp_servers is True
        assert agent.capabilities.mcp_http_headers is True
        assert agent.skills_dir == "/skills"
        assert len(agent.mcp_servers) == 1
        assert agent.mcp_header_env.refs["claims-server"]["Authorization"].startswith("MCP_AUTH_")


def test_skills_dir_native_wiring_and_staging() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        agent = AlexHarnessAgent(
            logs_dir=Path(tmp),
            model_name="openai/alex",
            skills_dir="/skills",
        )
        env = _FakeEnvironment(native_skills=True)
        ctx = AgentContext()

        asyncio.run(agent.configure(env))
        asyncio.run(agent.run("Eliminate layout shift on index.html.", env, ctx))

        # configure() stages /skills/. into ${ALEX_HOME:-$HOME/.alex}/skills/
        assert any(
            'SKILLS_DST="${ALEX_HOME:-$HOME/.alex}/skills"' in call["command"]
            and "/skills/." in call["command"]
            for call in env.exec_calls
        )
        # run() passes ALEX_SKILLS_DIR=/skills and invokes alex run without duplicating <available_skills>
        run_calls = [c for c in env.exec_calls if "alex run --model " in c["command"]]
        assert len(run_calls) == 1
        run_call = run_calls[0]
        assert run_call["env"] is not None
        assert run_call["env"]["ALEX_SKILLS_DIR"] == "/skills"
        assert "/skills/." in run_call["command"]
        assert "<available_skills>" not in run_call["command"]


def test_skills_dir_legacy_fallback_injects_available_skills_ahead_of_instruction() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        agent = AlexHarnessAgent(
            logs_dir=Path(tmp),
            model_name="openai/alex",
            skills_dir="/skills",
        )
        env = _FakeEnvironment(
            native_skills=False,
            skill_files={
                "/skills/cls-audit/SKILL.md": (
                    "---\n"
                    "name: cls-audit\n"
                    "description: >\n"
                    "  Measure and fix Cumulative Layout Shift\n"
                    "  in static web pages.\n"
                    "---\n"
                    "# CLS Audit\n"
                )
            },
        )
        ctx = AgentContext()
        asyncio.run(agent.run("Fix layout shift.", env, ctx))

        run_calls = [c for c in env.exec_calls if "alex run --model " in c["command"]]
        assert len(run_calls) == 1
        cmd = run_calls[0]["command"]
        assert run_calls[0]["env"]["ALEX_SKILLS_DIR"] == "/skills"
        assert "<available_skills>" in cmd
        assert "cls-audit" in cmd
        assert "/skills/cls-audit/SKILL.md" in cmd
        assert "Measure and fix Cumulative Layout Shift in static web pages." in cmd
        # Respects prompt-context-order: <available_skills> must precede the user instruction.
        assert cmd.index("<available_skills>") < cmd.index("Fix layout shift.")


def test_mcp_servers_config_stdio_sse_http_headers_and_plugin_install() -> None:
    assert normalize_alex_mcp_server_name("Medical.Claims") == "medical-claims"
    assert normalize_alex_mcp_server_name(" Claims API ") == "claims-api"

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        fake_alex = tmp_path / "alex"
        fake_alex_mcp = tmp_path / "alex-mcp"
        fake_alex.write_bytes(b"#!/bin/sh\necho alex 0.5.1\n")
        fake_alex_mcp.write_bytes(b"#!/bin/sh\necho alex-mcp 0.5.1\n")

        servers = [
            MCPServerConfig(
                name="Local.Tools",
                transport="stdio",
                command="python3",
                args=["/opt/mcp/server.py", "--mode", "strict"],
            ),
            MCPServerConfig(
                name="Claims API",
                transport="sse",
                url="http://claims-mcp:8000/sse",
                headers={"Authorization": "Bearer ${CLAIMS_TOKEN}"},
            ),
            MCPServerConfig(
                name="Docs-HTTP",
                transport="streamable-http",
                url="https://docs.internal/mcp",
                headers={"X-Api-Key": "${DOCS_KEY}"},
            ),
        ]
        agent = AlexHarnessAgent(
            logs_dir=tmp_path / "logs",
            model_name="openai/alex",
            local_bin=str(fake_alex),
            mcp_servers=servers,
            extra_env={
                "CLAIMS_TOKEN": "super-secret-claims-token",
                "DOCS_KEY": "super-secret-docs-key",
            },
        )
        cfg = agent._build_mcp_servers_config()
        assert cfg is not None
        srvs = cfg["servers"]
        assert set(srvs.keys()) == {"local-tools", "claims-api", "docs-http"}

        assert srvs["local-tools"]["transport"] == {
            "type": "stdio",
            "command": "python3",
            "args": ["/opt/mcp/server.py", "--mode", "strict"],
        }
        assert srvs["claims-api"]["transport"]["type"] == "sse"
        assert srvs["claims-api"]["transport"]["url"] == "http://claims-mcp:8000/sse"
        claims_var = srvs["claims-api"]["transport"]["env_headers"]["Authorization"]
        assert claims_var.startswith("MCP_AUTH_")

        assert srvs["docs-http"]["transport"]["type"] == "streamable_http"
        assert srvs["docs-http"]["transport"]["allow_stateless"] is True
        docs_var = srvs["docs-http"]["transport"]["env_headers"]["X-Api-Key"]
        assert docs_var.startswith("MCP_AUTH_")

        # Raw secrets must NEVER appear in the serialized servers.json config!
        serialized = json.dumps(cfg)
        assert "super-secret-claims-token" not in serialized
        assert "super-secret-docs-key" not in serialized

        # install() uploads both alex AND sibling alex-mcp when mcp_servers is non-empty!
        env = _FakeEnvironment()
        asyncio.run(agent.install(env))
        uploaded_targets = [target for _, target in env.uploads]
        assert "/usr/local/bin/alex" in uploaded_targets
        assert "/usr/local/bin/alex-mcp" in uploaded_targets

        # run() passes resolved MCP_AUTH_* env vars, writes servers.json (0600), and pre-warms alex-mcp refresh
        ctx = AgentContext()
        asyncio.run(agent.run("Process the medical claims.", env, ctx))
        run_calls = [c for c in env.exec_calls if "alex run --model " in c["command"]]
        assert len(run_calls) == 1
        run_call = run_calls[0]
        assert run_call["env"][claims_var] == "Bearer super-secret-claims-token"
        assert run_call["env"][docs_var] == "super-secret-docs-key"
        assert "servers.json" in run_call["command"]
        assert "umask 077" in run_call["command"]
        assert "alex-mcp refresh --json" in run_call["command"]
        assert "super-secret-claims-token" not in run_call["command"]
        assert "super-secret-docs-key" not in run_call["command"]


def test_remote_mcp_plugin_unlock_when_no_local_mcp_bin_exists() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        fake_alex = tmp_path / "alex"
        fake_alex.write_bytes(b"#!/bin/sh\necho alex 0.5.1\n")

        agent = AlexHarnessAgent(
            logs_dir=tmp_path / "logs",
            model_name="openai/alex",
            local_bin=str(fake_alex),
            install_channel="v0.5.1",
            mcp_servers=[
                MCPServerConfig(name="claims", transport="sse", url="http://claims:8000/sse")
            ],
        )
        env = _FakeEnvironment()
        asyncio.run(agent.install(env))

        # Only alex uploaded; alex-mcp unlocked via signed `alex plugins unlock mcp`
        assert [t for _, t in env.uploads] == ["/usr/local/bin/alex"]
        assert any(
            "plugins unlock mcp" in c["command"]
            and "ALEX_PLUGINS_DIR=/usr/local/bin" in c["command"]
            and "releases/download/v0.5.1" in c["command"]
            and c["user"] == "root"
            for c in env.exec_calls
        )


def test_vanilla_task_without_skills_or_mcp_has_zero_extra_overhead() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        fake_alex = tmp_path / "alex"
        fake_alex_mcp = tmp_path / "alex-mcp"
        fake_alex.write_bytes(b"#!/bin/sh\necho alex 0.5.1\n")
        fake_alex_mcp.write_bytes(b"#!/bin/sh\necho alex-mcp 0.5.1\n")

        agent = AlexHarnessAgent(
            logs_dir=tmp_path / "logs",
            model_name="openai/alex",
            local_bin=str(fake_alex),
        )
        assert agent._build_register_skills_command() is None
        assert agent._build_mcp_servers_config() is None
        assert agent._build_register_mcp_servers_command() is None

        env = _FakeEnvironment()
        asyncio.run(agent.install(env))
        asyncio.run(agent.configure(env))
        asyncio.run(agent.run("Solve standard task.", env, AgentContext()))

        # Sibling alex-mcp must NOT be uploaded when task configures no MCP servers!
        assert [t for _, t in env.uploads] == ["/usr/local/bin/alex"]
        run_calls = [c for c in env.exec_calls if "alex run --model " in c["command"]]
        assert len(run_calls) == 1
        assert "ALEX_SKILLS_DIR" not in run_calls[0]["env"]
        assert "servers.json" not in run_calls[0]["command"]
        assert "alex-mcp" not in run_calls[0]["command"]
        assert "SKILLS_DST" not in run_calls[0]["command"]


def test_explicit_local_mcp_bin_and_skip_install_configure_path() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        custom_mcp = tmp_path / "custom-alex-mcp"
        custom_mcp.write_bytes(b"#!/bin/sh\necho alex-mcp 0.5.1\n")

        agent = AlexHarnessAgent(
            logs_dir=tmp_path / "logs",
            model_name="openai/alex",
            local_mcp_bin=str(custom_mcp),
            skip_install=True,
            mcp_servers=[
                MCPServerConfig(name="claims", transport="sse", url="http://claims:8000/sse"),
                MCPServerConfig(name="Claims.", transport="stdio", command="echo", args=["ok"]),
            ],
        )
        cfg = agent._build_mcp_servers_config()
        assert cfg is not None
        assert set(cfg["servers"].keys()) == {"claims", "claims-2"}

        env = _FakeEnvironment()
        asyncio.run(agent.configure(env))
        assert env.uploads == [(custom_mcp, "/usr/local/bin/alex-mcp")]
        assert any("servers.json" in c["command"] for c in env.exec_calls)

        missing_agent = AlexHarnessAgent(
            logs_dir=tmp_path / "logs2",
            local_mcp_bin=str(tmp_path / "does-not-exist"),
            mcp_servers=[MCPServerConfig(name="claims", transport="sse", url="http://claims:8000/sse")],
        )
        try:
            asyncio.run(missing_agent.install(_FakeEnvironment()))
            raise AssertionError("expected FileNotFoundError for missing local_mcp_bin")
        except FileNotFoundError:
            pass


def test_artifact_download_and_json_errors_are_logged_and_recorded() -> None:
    import logging

    class _FailingDownloadEnv(_FakeEnvironment):
        async def download_file(self, source_path: str, target_path: Path | str) -> None:
            raise RuntimeError(f"download failed for {source_path}")

    with tempfile.TemporaryDirectory() as tmp:
        logs_dir = Path(tmp) / "logs"
        logs_dir.mkdir()
        agent = AlexHarnessAgent(logs_dir=logs_dir, model_name="openai/alex")

        records: list[logging.LogRecord] = []

        class _Capture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(record)

        harbor_logger = logging.getLogger("benchmarks.harbor.alex_agent")
        handler = _Capture()
        harbor_logger.addHandler(handler)
        try:
            # 1) Remote download failures must be logged and recorded in context.metadata.
            ctx = AgentContext()
            asyncio.run(agent._collect_artifacts_and_context(_FailingDownloadEnv(), ctx, "test"))
            assert ctx.metadata is not None
            errors = ctx.metadata.get("alex_artifact_errors") or []
            assert any("download /logs/agent/alex-report.json" in e for e in errors)
            assert any("download /tmp/alex-harbor-report.json" in e for e in errors)

            # 2) Corrupt local alex-report.json must be logged and recorded instead of silently swallowed.
            (logs_dir / "alex-report.json").write_text("{corrupt json", encoding="utf-8")
            ctx2 = AgentContext()
            agent.populate_context_post_run(ctx2)
            assert ctx2.metadata is not None
            errors2 = ctx2.metadata.get("alex_artifact_errors") or []
            assert any("parse alex-report.json" in e for e in errors2)
            assert any("Failed to parse local report" in r.getMessage() for r in records)
        finally:
            harbor_logger.removeHandler(handler)


if __name__ == "__main__":
    test_atif_conversion_produces_valid_harbor_trajectory()
    test_agent_instantiation_and_options()
    test_post_run_populates_metadata_and_recovers_bind_mounted_sessions()
    test_summarize_tb4_emits_canonical_data_driven_final_answer_slop_receipt()
    test_capabilities_declare_skills_mcp_servers_and_http_headers()
    test_skills_dir_native_wiring_and_staging()
    test_skills_dir_legacy_fallback_injects_available_skills_ahead_of_instruction()
    test_mcp_servers_config_stdio_sse_http_headers_and_plugin_install()
    test_remote_mcp_plugin_unlock_when_no_local_mcp_bin_exists()
    test_vanilla_task_without_skills_or_mcp_has_zero_extra_overhead()
    test_explicit_local_mcp_bin_and_skip_install_configure_path()
    test_artifact_download_and_json_errors_are_logged_and_recorded()
    print("OK: all Harbor 0.28+ AlexHarnessAgent ATIF, Skills, MCP & Final-Answer Unslop tests passed")
