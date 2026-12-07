"""Harbor BaseInstalledAgent adapter for `automagik-si/alex`.

Installs the prebuilt SHA-256 verified ~10 MiB static Rust `alex` binary directly
inside the Harbor task container (zero Node/Python runtime bloat) and captures
structured `RunReport` Harness Tax telemetry (KV cache hit %, KV thrash turns,
edit match tiers / failure classes, cap exit reasons, TTFT, and token usage).

Usage:
    harbor run \\
      --dataset terminal-bench@2.0 \\
      --agent-import-path benchmarks.harbor.alex_agent:AlexHarnessAgent \\
      --model openai/alex-eco \\
      --n-concurrent 8
"""

from __future__ import annotations

import json
import os
import shlex
from typing import Any

from harbor.agents.installed.base import BaseInstalledAgent, with_prompt_template
from harbor.environments.base import BaseEnvironment
from harbor.models.agent.context import AgentContext

DEFAULT_INSTALL_URL = "https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh"
REPORT_PATH = "/tmp/alex-harbor-report.json"


class AlexHarnessAgent(BaseInstalledAgent):
    """Harbor agent wrapper for the Automagik-native `alex` Rust harness."""

    @staticmethod
    def name() -> str:
        return "alex"

    def _install_channel_args(self) -> str:
        version = os.environ.get("ALEX_HARBOR_VERSION", "").strip()
        if version and version != "edge":
            if version == "stable":
                return ""
            return f" -s -- --version {shlex.quote(version)}"
        return " -s -- --edge"

    async def install(self, environment: BaseEnvironment) -> None:
        install_url = os.environ.get("ALEX_INSTALL_URL", DEFAULT_INSTALL_URL).strip() or DEFAULT_INSTALL_URL
        args = self._install_channel_args()
        cmd = (
            f"curl -fsSL {shlex.quote(install_url)} | bash{args} && "
            "export PATH=\"$HOME/.local/bin:/usr/local/bin:$PATH\" && "
            "ln -sf \"$HOME/.local/bin/alex\" /usr/local/bin/alex 2>/dev/null || true && "
            "alex --version"
        )
        await self.exec_as_root(environment, command=cmd)

    def _resolved_model(self) -> str:
        raw = (self.model_name or os.environ.get("ALEX_MODEL") or "alex-eco").strip()
        if "/" in raw:
            prefix, rest = raw.split("/", 1)
            if prefix in ("openai", "litellm", "automagik", "alex"):
                return rest
        return raw

    @with_prompt_template
    async def run(
        self,
        instruction: str,
        environment: BaseEnvironment,
        context: AgentContext,
    ) -> None:
        model = self._resolved_model()
        thinking = os.environ.get("ALEX_THINKING", "high").strip() or "high"
        max_turns = os.environ.get("ALEX_MAX_TURNS", "120").strip() or "120"
        base_url = (
            os.environ.get("ALEX_BASE_URL")
            or os.environ.get("OPENAI_BASE_URL")
            or "https://llm.automagik.si/v1"
        ).strip()
        api_key = (
            os.environ.get("ALEX_API_KEY")
            or os.environ.get("OPENAI_API_KEY")
            or ""
        ).strip()

        env_parts = [
            'PATH="$HOME/.local/bin:/usr/local/bin:$PATH"',
            f"ALEX_BASE_URL={shlex.quote(base_url)}",
        ]
        if api_key:
            env_parts.append(f"ALEX_API_KEY={shlex.quote(api_key)}")

        extra_flags = os.environ.get("ALEX_EXTRA_FLAGS", "").strip()
        flag_suffix = f" {extra_flags}" if extra_flags else ""

        cmd = (
            f"{' '.join(env_parts)} "
            f"alex run --model {shlex.quote(model)} "
            f"--base-url {shlex.quote(base_url)} "
            f"--thinking {shlex.quote(thinking)} "
            f"--max-turns {shlex.quote(max_turns)} "
            f"--output-json {shlex.quote(REPORT_PATH)}"
            f"{flag_suffix} "
            f"-p {shlex.quote(instruction)}"
        )
        await self.exec_as_agent(environment, command=cmd)
        await self._populate_context_from_report(environment, context)

    async def _populate_context_from_report(
        self,
        environment: BaseEnvironment,
        context: AgentContext,
    ) -> None:
        try:
            res = await self.exec_as_agent(
                environment,
                command=f"cat {shlex.quote(REPORT_PATH)} 2>/dev/null || true",
            )
            raw = getattr(res, "stdout", None) or ""
            if not raw.strip():
                return
            report: dict[str, Any] = json.loads(raw)
        except Exception:
            return

        usage = report.get("usage") or {}
        prompt_tokens = int(usage.get("prompt_tokens") or 0)
        cached_tokens = int(usage.get("cached_tokens") or 0)
        completion_tokens = int(usage.get("completion_tokens") or 0)

        if hasattr(context, "n_input_tokens"):
            context.n_input_tokens = prompt_tokens
        if hasattr(context, "n_cache_tokens"):
            context.n_cache_tokens = cached_tokens
        if hasattr(context, "n_output_tokens"):
            context.n_output_tokens = completion_tokens

        meta = getattr(context, "metadata", None)
        if isinstance(meta, dict):
            meta["alex_report"] = {
                "status": report.get("status"),
                "cap_exit_reason": report.get("cap_exit_reason"),
                "turns": report.get("turns"),
                "wall_ms": report.get("wall_ms"),
                "ttft_ms": report.get("ttft_ms"),
                "decode_tok_s": report.get("decode_tok_s"),
                "kv_cache_hit_pct": report.get("kv_cache_hit_pct"),
                "kv_thrash_turns": report.get("kv_thrash_turns"),
                "edit_stats": report.get("edit_stats"),
            }
