"""Harbor 0.28+ BaseInstalledAgent adapter for `automagik-si/alex`.

Supports both Terminal-Bench 4 (`terminal-bench/terminal-bench@4`) and
Terminal-Bench 2.0 (`terminal-bench@2.0`), with:
- Zero-bloat prebuilt static Rust binary install (<1s, works across Debian/Ubuntu/Alpine/CUDA containers)
- Instant local binary upload mode (`--ak local_bin=/path/to/alex` or `ALEX_LOCAL_BIN`)
- Full ATIF trajectory export (`trajectory.json`) for `harbor view` and `harbor upload` / tbench.ai submission
- Rich Harness Tax telemetry (`kv_cache_hit_pct`, `kv_thrash_turns`, `edit_stats`, `cap_exit_reason`, TTFT)

Usage (Terminal-Bench 4):
    PYTHONPATH=. harbor run \\
      -d terminal-bench/terminal-bench@4 \\
      --agent benchmarks.harbor.alex_agent:AlexHarnessAgent \\
      --model openai/alex-bench-nvfp4 \\
      --ak reasoning_effort=high \\
      --ak max_turns=200 \\
      --n-concurrent 4
"""

from __future__ import annotations

import json
import logging
import os
import shlex
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Annotated, Any, Literal, override

logger = logging.getLogger(__name__)

from pydantic import AliasChoices, Field

from harbor.agents.agent_auth_resolution import ModelConnectionSpec, ProviderAccess
from harbor.agents.capabilities import AgentCapabilities
from harbor.agents.installed.base import BaseInstalledAgent, with_prompt_template
from harbor.agents.options import InstalledAgentOptions
from harbor.environments.base import BaseEnvironment
from harbor.models.agent.context import AgentContext
from harbor.models.model_api_format import ModelApiFormat
from harbor.models.trajectories import (
    Agent,
    FinalMetrics,
    Metrics,
    Observation,
    ObservationResult,
    Step,
    ToolCall,
    Trajectory,
)
from harbor.utils.trajectory_utils import format_trajectory_json

DEFAULT_INSTALL_URL = "https://raw.githubusercontent.com/automagik-si/alex/dev/install.sh"
DEFAULT_PLUGINS_RELEASE_BASE = "https://github.com/automagik-si/alex/releases/latest/download"
REMOTE_ALEX_BIN = "/usr/local/bin/alex"
REMOTE_ALEX_MCP_BIN = "/usr/local/bin/alex-mcp"
REMOTE_REPORT_PATH = "/logs/agent/alex-report.json"
REMOTE_SESSIONS_DIR = "/logs/agent/sessions"
FALLBACK_REPORT_PATH = "/tmp/alex-harbor-report.json"
FALLBACK_SESSIONS_DIR = "/tmp/alex-harbor-sessions"


def normalize_alex_mcp_server_name(raw: str) -> str:
    """Normalize an MCP server name identically to `plugins/mcp/src/registry.rs::normalize_server_name`."""
    out: list[str] = []
    for ch in raw.strip():
        lower = ch.lower()
        if lower.isascii() and (lower.isalnum() or lower in ("-", "_")):
            out.append(lower)
        elif (lower.isspace() or lower == ".") and (not out or out[-1] != "-"):
            out.append("-")
    return "".join(out).strip("-")


def _parse_skill_frontmatter(raw: str, fallback_name: str) -> dict[str, str] | None:
    """Parse Agent Skills `SKILL.md` YAML frontmatter (`name`, `description`) without external deps."""
    cleaned = raw.lstrip("\ufeff").replace("\r\n", "\n")
    if not cleaned.strip():
        return None
    lines = cleaned.splitlines()
    frontmatter_lines: list[str] = []
    body_lines = lines
    if lines and lines[0].strip() == "---":
        for idx in range(1, len(lines)):
            if lines[idx].strip() in ("---", "..."):
                frontmatter_lines = lines[1:idx]
                body_lines = lines[idx + 1 :]
                break

    fields: dict[str, str] = {}
    i = 0
    while i < len(frontmatter_lines):
        line = frontmatter_lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or line[0] in (" ", "\t") or ":" not in line:
            i += 1
            continue
        raw_key, raw_val = line.split(":", 1)
        key = raw_key.strip().lower()
        val = raw_val.strip()
        if val in (">", ">-", ">+", "|", "|-", "|+"):
            block: list[str] = []
            i += 1
            while i < len(frontmatter_lines):
                nxt = frontmatter_lines[i]
                if nxt.startswith((" ", "\t")):
                    block.append(nxt.strip())
                    i += 1
                elif not nxt.strip():
                    block.append("")
                    i += 1
                else:
                    break
            fields[key] = " ".join(" ".join(block).split())
            continue
        if not val:
            cont: list[str] = []
            i += 1
            while i < len(frontmatter_lines):
                nxt = frontmatter_lines[i]
                if nxt.startswith((" ", "\t")):
                    t = nxt.strip()
                    if t and not t.startswith("-") and ": " not in t:
                        cont.append(t)
                    i += 1
                else:
                    break
            if cont:
                fields[key] = " ".join(" ".join(cont).split())
            continue
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            parsed = val[1:-1].replace('\\"', '"').replace("\\\\", "\\").replace("\\n", " ")
            i += 1
        elif len(val) >= 2 and val[0] == "'" and val[-1] == "'":
            parsed = val[1:-1].replace("''", "'")
            i += 1
        else:
            parts = [val]
            i += 1
            while i < len(frontmatter_lines):
                nxt = frontmatter_lines[i]
                if nxt.startswith((" ", "\t")):
                    t = nxt.strip()
                    if t:
                        parts.append(t)
                    i += 1
                else:
                    break
            parsed = " ".join(" ".join(parts).split())
        fields[key] = parsed

    name = fields.get("name", "").strip() or fallback_name.strip()
    if not name:
        return None
    desc = " ".join(fields.get("description", "").split())
    if not desc:
        heading_fallback = ""
        for bline in body_lines:
            t = bline.strip()
            if not t or t.startswith("```"):
                continue
            if t.startswith("#"):
                if not heading_fallback:
                    heading_fallback = t.lstrip("#").strip()
                continue
            desc = " ".join(t.split())
            break
        if not desc:
            desc = heading_fallback
    if len(desc) > 300:
        desc = desc[:300].rstrip() + "…"
    return {"name": name, "description": desc}


class AlexOptions(InstalledAgentOptions):
    """Typed Harbor CLI options (`--ak key=value`) for `AlexHarnessAgent`."""

    reasoning_effort: Annotated[
        Literal["off", "minimal", "low", "medium", "high", "xhigh"] | None,
        Field(
            default=None,
            validation_alias=AliasChoices("reasoning_effort", "thinking"),
            description="Alex thinking/reasoning effort level (default: high).",
        ),
    ] = None
    max_turns: int | None = Field(
        default=None,
        ge=0,
        description="Maximum agent turns per task (default: 400; 0 = flexible up to 1000).",
    )
    fast: bool = Field(
        default=False,
        description="Enable paid fast speed mode (`--fast` -> `X-Alex-Speed: fast`; requires `alex` tier).",
    )
    local_bin: str | None = Field(
        default=None,
        description="Optional host path to a prebuilt static Linux `alex` binary to upload directly.",
    )
    local_mcp_bin: str | None = Field(
        default=None,
        description="Optional host path to a prebuilt static Linux `alex-mcp` plugin binary (auto-detected next to `local_bin` if omitted).",
    )
    install_channel: str | None = Field(
        default=None,
        description="Release channel or tag for install.sh ('edge', 'stable', or e.g. 'v0.5.0').",
    )


def _utc_iso_from_ms(ts_ms: Any) -> str | None:
    if not isinstance(ts_ms, (int, float)) or ts_ms <= 0:
        return None
    return datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).isoformat()


def convert_alex_session_to_atif(
    session_jsonl_path: Path,
    *,
    report: dict[str, Any] | None = None,
    instruction: str | None = None,
    agent_version: str | None = None,
) -> Trajectory | None:
    """Convert an `alex` append-only session JSONL log into a Harbor ATIF `Trajectory`."""
    if not session_jsonl_path.is_file():
        return None

    records: list[dict[str, Any]] = []
    malformed_lines = 0
    for line_no, raw_line in enumerate(
        session_jsonl_path.read_text(encoding="utf-8", errors="replace").splitlines(),
        start=1,
    ):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            malformed_lines += 1
            if malformed_lines <= 5:
                logger.warning(
                    "Skipping malformed JSONL line %d in %s: %s",
                    line_no,
                    session_jsonl_path,
                    exc,
                )
            continue
        if isinstance(obj, dict):
            records.append(obj)
    if malformed_lines > 5:
        logger.warning(
            "Skipped %d total malformed JSONL lines in %s",
            malformed_lines,
            session_jsonl_path,
        )

    if not records:
        return None

    meta = next((r for r in records if r.get("type") == "session_meta"), {})
    summary = next((r for r in reversed(records) if r.get("type") == "run_summary"), {})

    session_id = str(meta.get("run_id") or (report or {}).get("run_id") or session_jsonl_path.stem)
    model_name = str(meta.get("model") or (report or {}).get("model") or "unknown")
    reasoning_effort = meta.get("thinking") or (report or {}).get("thinking")

    # Group tool_result events by (turn, tool_call_id) to pair as Observation on each assistant Step.
    tool_results_by_turn: dict[int, list[dict[str, Any]]] = {}
    for rec in records:
        if rec.get("type") == "tool_result":
            t = int(rec.get("turn") or 0)
            tool_results_by_turn.setdefault(t, []).append(rec)

    steps: list[Step] = []
    step_id = 1
    if instruction:
        steps.append(
            Step(
                step_id=step_id,
                timestamp=_utc_iso_from_ms(meta.get("ts_utc_ms")),
                source="user",
                message=instruction,
            )
        )
        step_id += 1

    total_prompt = 0
    total_cached = 0
    total_completion = 0

    for rec in records:
        if rec.get("type") != "message":
            continue
        turn = int(rec.get("turn") or 0)
        msg = rec.get("message") or {}
        blocks = msg.get("content") or []
        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for blk in blocks:
            if not isinstance(blk, dict):
                continue
            btype = blk.get("type")
            if btype == "text" and isinstance(blk.get("text"), str):
                text_parts.append(blk["text"])
            elif btype == "toolCall":
                args = blk.get("arguments")
                if not isinstance(args, dict):
                    args = {"raw": args}
                tool_calls.append(
                    ToolCall(
                        tool_call_id=str(blk.get("id") or f"call_{step_id}"),
                        function_name=str(blk.get("name") or "unknown"),
                        arguments=args,
                    )
                )

        usage = msg.get("usage") or {}
        kv = rec.get("kv_cache") or {}
        uncached_in = int(usage.get("input") or 0)
        cached_in = int(kv.get("cached_tokens") or usage.get("cacheRead") or 0)
        prompt_toks = int(kv.get("prompt_tokens") or (uncached_in + cached_in))
        completion_toks = int(usage.get("output") or 0)
        total_prompt += prompt_toks
        total_cached += cached_in
        total_completion += completion_toks

        obs_results: list[ObservationResult] = []
        for tr in tool_results_by_turn.get(turn, []):
            call_id = str(tr.get("tool_call_id") or "")
            status_word = "ok" if tr.get("ok") else "error"
            meta_bits = [f"{tr.get('output_bytes', 0)} bytes"]
            if tr.get("wall_ms") is not None:
                meta_bits.append(f"{tr['wall_ms']}ms")
            if tr.get("exit_code") is not None:
                meta_bits.append(f"exit={tr['exit_code']}")
            if tr.get("timed_out"):
                meta_bits.append("timed_out")
            if tr.get("match_kind"):
                meta_bits.append(f"match_kind={tr['match_kind']}")
            if tr.get("error_class"):
                meta_bits.append(f"error_class={tr['error_class']}")
            header = f"{tr.get('name', 'tool')}: {status_word} ({', '.join(meta_bits)})"
            preview = tr.get("output_preview")
            content = f"{header}\n{preview}" if isinstance(preview, str) and preview.strip() else header
            obs_results.append(ObservationResult(source_call_id=call_id or None, content=content))

        step_extra: dict[str, Any] = {}
        if kv:
            step_extra["kv_cache"] = kv
        if rec.get("latency"):
            step_extra["latency"] = rec["latency"]
        if rec.get("finish_reason"):
            step_extra["finish_reason"] = rec["finish_reason"]

        steps.append(
            Step(
                step_id=step_id,
                timestamp=_utc_iso_from_ms(rec.get("ts_utc_ms")),
                source="agent",
                model_name=model_name,
                reasoning_effort=str(reasoning_effort) if reasoning_effort else None,
                message="\n".join(text_parts),
                reasoning_content=msg.get("reasoning_content") or None,
                tool_calls=tool_calls or None,
                observation=Observation(results=obs_results) if obs_results else None,
                metrics=Metrics(
                    prompt_tokens=prompt_toks,
                    cached_tokens=cached_in,
                    completion_tokens=completion_toks,
                ),
                extra=step_extra or None,
            )
        )
        step_id += 1

    if not steps:
        return None

    sum_usage = (report or {}).get("usage") or summary.get("usage") or {}
    final_prompt = int(sum_usage.get("prompt_tokens") or total_prompt)
    final_cached = int(sum_usage.get("cached_tokens") or total_cached)
    final_completion = int(sum_usage.get("completion_tokens") or total_completion)

    final_extra: dict[str, Any] = {}
    if report:
        for k in (
            "status",
            "cap_exit_reason",
            "kv_cache_hit_pct",
            "kv_thrash_turns",
            "edit_stats",
            "time_breakdown",
            "incident_stats",
            "recovery_stats",
            "tool_stats",
            "wall_ms",
            "ttft_ms",
            "decode_tok_s",
        ):
            if report.get(k) is not None:
                final_extra[k] = report[k]

    return Trajectory(
        session_id=session_id,
        agent=Agent(
            name="alex",
            version=agent_version or "0.5.0",
            model_name=model_name,
        ),
        steps=steps,
        final_metrics=FinalMetrics(
            total_prompt_tokens=final_prompt,
            total_cached_tokens=final_cached,
            total_completion_tokens=final_completion,
            total_steps=len(steps),
            extra=final_extra or None,
        ),
    )


class AlexHarnessAgent(BaseInstalledAgent):
    """Harbor 0.28+ installed agent adapter for `automagik-si/alex`."""

    capabilities = AgentCapabilities(
        base_url=True,
        reasoning_effort=True,
        atif=True,
        skills=True,
        mcp_servers=True,
        mcp_http_headers=True,
    )
    MODEL_CONNECTION = ModelConnectionSpec(
        default_provider="openai",
        agent_provider_access=ProviderAccess(
            api_key_candidate_names=["ALEX_API_KEY", "AUTOMAGIK_LLM_API_KEY", "OPENAI_API_KEY"],
            base_url_candidate_names=["ALEX_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE"],
        ),
        api_key_destination_names={"default": "ALEX_API_KEY"},
        base_url_destination_names={"default": "ALEX_BASE_URL"},
        supported_api_formats=[ModelApiFormat.OPENAI_CHAT_COMPLETIONS],
        default_api_format_by_provider={"default": ModelApiFormat.OPENAI_CHAT_COMPLETIONS},
    )

    options_model = AlexOptions
    options: AlexOptions

    @staticmethod
    @override
    def name() -> str:
        return "alex"

    @override
    def get_version_command(self) -> str | None:
        return "alex --version"

    @override
    def parse_version(self, stdout: str) -> str:
        last = stdout.strip().splitlines()[-1].strip()
        return last.removeprefix("alex ").strip() or last

    @property
    @override
    def remote_session_logs_dir(self) -> PurePosixPath | None:
        return PurePosixPath(REMOTE_SESSIONS_DIR)

    def _resolved_install_channel(self) -> str:
        return (
            (self.options.install_channel if self.options else None)
            or self._version
            or os.environ.get("ALEX_HARBOR_VERSION", "")
            or "edge"
        ).strip()

    def _install_channel_args(self) -> str:
        channel = self._resolved_install_channel()
        if channel in ("", "edge", "latest"):
            return " -s -- --edge"
        if channel == "stable":
            return ""
        return f" -s -- --version {shlex.quote(channel)}"

    def _plugins_release_base_url(self) -> str:
        override_url = (self._get_env("ALEX_PLUGINS_BASE_URL") or "").strip()
        if override_url:
            return override_url
        channel = self._resolved_install_channel()
        if channel in ("", "edge", "latest"):
            return "https://github.com/automagik-si/alex/releases/download/edge"
        if channel == "stable":
            return DEFAULT_PLUGINS_RELEASE_BASE
        return f"https://github.com/automagik-si/alex/releases/download/{channel}"

    def _resolve_local_mcp_bin(self) -> Path | None:
        explicit = (
            (self.options.local_mcp_bin if self.options else None)
            or os.environ.get("ALEX_LOCAL_MCP_BIN", "")
        ).strip()
        if explicit:
            src = Path(explicit)
            if not src.is_file():
                raise FileNotFoundError(f"ALEX_LOCAL_MCP_BIN / local_mcp_bin not found: {src}")
            return src
        local_bin = (
            (self.options.local_bin if self.options else None)
            or os.environ.get("ALEX_LOCAL_BIN", "")
        ).strip()
        if local_bin:
            sibling = Path(local_bin).parent / "alex-mcp"
            if sibling.is_file():
                return sibling
        return None

    async def _ensure_mcp_plugin_installed(self, environment: BaseEnvironment) -> None:
        """Install `alex-mcp` alongside `alex` ONLY when Harbor configured MCP servers."""
        if not self.mcp_servers:
            return
        local_mcp = self._resolve_local_mcp_bin()
        if local_mcp is not None:
            await environment.upload_file(local_mcp, REMOTE_ALEX_MCP_BIN)
            await self.exec_as_root(
                environment,
                command=f"chmod 0755 {shlex.quote(REMOTE_ALEX_MCP_BIN)} && {shlex.quote(REMOTE_ALEX_MCP_BIN)} --version",
            )
            return

        base_url = self._plugins_release_base_url()
        unlock_cmd = (
            'export PATH="/usr/local/bin:$HOME/.local/bin:$PATH"; '
            f'if ! command -v alex-mcp >/dev/null 2>&1 && [ ! -x {shlex.quote(REMOTE_ALEX_MCP_BIN)} ] '
            '&& [ ! -x "$HOME/.alex/plugins/alex-mcp" ]; then '
            f'  ALEX_PLUGINS_DIR=/usr/local/bin ALEX_PLUGINS_BASE_URL={shlex.quote(base_url)} '
            f'  {shlex.quote(REMOTE_ALEX_BIN)} plugins unlock mcp && '
            f'  chmod 0755 {shlex.quote(REMOTE_ALEX_MCP_BIN)}; '
            'fi'
        )
        await self.exec_as_root(environment, command=unlock_cmd)

    def _build_register_skills_command(self) -> str | None:
        """Return a shell command staging Harbor `skills_dir` into `${ALEX_HOME:-$HOME/.alex}/skills/`."""
        if not self.skills_dir:
            return None
        src_dir = shlex.quote(self.skills_dir)
        src_contents = shlex.quote(f"{self.skills_dir.rstrip('/') or '/'}/.")
        return (
            f'if [ -d {src_dir} ]; then '
            'SKILLS_DST="${ALEX_HOME:-$HOME/.alex}/skills"; '
            'mkdir -p "$SKILLS_DST" && '
            f'cp -r {src_contents} "$SKILLS_DST/" 2>/dev/null || true; '
            'fi'
        )

    def _build_mcp_servers_config(self) -> dict[str, Any] | None:
        """Compile Harbor `MCPServerConfig` entries into `alex-mcp`'s `~/.alex/mcp/servers.json` schema.

        HTTP header credentials are referenced strictly by Harbor-generated env var names
        (`env_headers`) so raw secrets are never written to disk inside the container.
        """
        if not self.mcp_servers:
            return None
        header_refs = self.mcp_header_env.refs
        servers: dict[str, dict[str, Any]] = {}
        for idx, server in enumerate(self.mcp_servers, start=1):
            base_name = normalize_alex_mcp_server_name(server.name) or f"mcp-{idx}"
            norm_name = base_name
            suffix = 2
            while norm_name in servers:
                norm_name = f"{base_name}-{suffix}"
                suffix += 1

            if server.transport == "stdio":
                transport: dict[str, Any] = {
                    "type": "stdio",
                    "command": server.command,
                    "args": list(server.args),
                }
            elif server.transport == "sse":
                transport = {
                    "type": "sse",
                    "url": server.url,
                }
                if server.name in header_refs:
                    transport["env_headers"] = dict(header_refs[server.name])
            else:
                transport = {
                    "type": "streamable_http",
                    "url": server.url,
                    "allow_stateless": True,
                }
                if server.name in header_refs:
                    transport["env_headers"] = dict(header_refs[server.name])

            servers[norm_name] = {
                "name": norm_name,
                "description": f"Harbor MCP server ({server.transport})",
                "transport": transport,
                "official": False,
            }
        return {"servers": servers}

    def _build_register_mcp_servers_command(self) -> str | None:
        """Return a shell command writing mode-0600 `${ALEX_MCP_DIR:-${ALEX_HOME:-$HOME/.alex}/mcp}/servers.json`."""
        config = self._build_mcp_servers_config()
        if not config:
            return None
        payload = json.dumps(config, indent=2) + "\n"
        return (
            'MCP_DIR="${ALEX_MCP_DIR:-${ALEX_HOME:-$HOME/.alex}/mcp}"; '
            'mkdir -p "$MCP_DIR" && chmod 700 "$MCP_DIR" && '
            f'(umask 077 && printf \'%s\' {shlex.quote(payload)} > "$MCP_DIR/servers.json")'
        )

    async def _supports_native_skills(self, environment: BaseEnvironment) -> bool:
        """Check whether the container's `alex` binary natively discovers `ALEX_SKILLS_DIR`."""
        cached = getattr(self, "_native_skills_supported", None)
        if isinstance(cached, bool):
            return cached
        supported = False
        try:
            res = await environment.exec(
                command='export PATH="/usr/local/bin:$HOME/.local/bin:$PATH"; alex help run env 2>/dev/null || true',
                timeout_sec=10,
            )
            stdout = getattr(res, "stdout", None) or ""
            supported = "ALEX_SKILLS_DIR" in stdout
        except Exception as exc:
            logger.warning("Failed probing native ALEX_SKILLS_DIR support: %s", exc)
            supported = False
        self._native_skills_supported = supported
        return supported

    async def _build_fallback_skills_prompt_block(self, environment: BaseEnvironment) -> str | None:
        """Discover Agent Skills in `self.skills_dir` for older `alex` binaries lacking `ALEX_SKILLS_DIR`."""
        if not self.skills_dir:
            return None
        src = shlex.quote(self.skills_dir)
        try:
            find_res = await environment.exec(
                command=(
                    f'if [ -d {src} ]; then '
                    f'(find -L {src} -mindepth 1 -maxdepth 2 \\( -name SKILL.md -o -name skill.md \\) -type f 2>/dev/null '
                    f'|| find {src} -mindepth 1 -maxdepth 2 \\( -name SKILL.md -o -name skill.md \\) -type f 2>/dev/null) | sort -u; '
                    'fi'
                ),
                timeout_sec=10,
            )
        except Exception as exc:
            logger.warning("Failed listing SKILL.md files in %s: %s", self.skills_dir, exc)
            return None
        if getattr(find_res, "return_code", 1) != 0 or not (getattr(find_res, "stdout", None) or "").strip():
            return None

        entries: list[tuple[str, str, str]] = []
        seen: set[str] = set()
        for skill_md_path in (find_res.stdout or "").strip().splitlines():
            skill_md_path = skill_md_path.strip()
            if not skill_md_path:
                continue
            try:
                cat_res = await environment.exec(
                    command=f"head -c 8192 {shlex.quote(skill_md_path)}",
                    timeout_sec=10,
                )
            except Exception as exc:
                logger.warning("Failed reading skill file %s: %s", skill_md_path, exc)
                continue
            if getattr(cat_res, "return_code", 1) != 0 or not (getattr(cat_res, "stdout", None) or ""):
                continue
            fallback_name = PurePosixPath(skill_md_path).parent.name
            parsed = _parse_skill_frontmatter(cat_res.stdout, fallback_name)
            if not parsed:
                continue
            key = parsed["name"].lower()
            if key in seen:
                continue
            seen.add(key)
            entries.append((parsed["name"], parsed["description"], skill_md_path))

        if not entries:
            return None
        lines = [
            "<available_skills>",
            "Task/workspace skills discovered on disk. Before acting on any matching domain, read the full skill instructions via `read` at the listed `SKILL.md` path:",
        ]
        for name, desc, location in entries:
            if desc:
                lines.append(f"- `{name}` (`{location}`): {desc}")
            else:
                lines.append(f"- `{name}` (`{location}`)")
        lines.append("</available_skills>")
        return "\n".join(lines)

    @override
    async def install(self, environment: BaseEnvironment) -> None:
        # Fail fast on an invalid explicit local_mcp_bin before installing system deps or binaries.
        if self.mcp_servers:
            self._resolve_local_mcp_bin()
        local_bin = (
            (self.options.local_bin if self.options else None)
            or os.environ.get("ALEX_LOCAL_BIN", "")
        ).strip()
        if local_bin:
            src = Path(local_bin)
            if not src.is_file():
                raise FileNotFoundError(f"ALEX_LOCAL_BIN / local_bin not found: {src}")
            await environment.upload_file(src, REMOTE_ALEX_BIN)
            await self.exec_as_root(
                environment,
                command=f"chmod 0755 {shlex.quote(REMOTE_ALEX_BIN)} && {shlex.quote(REMOTE_ALEX_BIN)} --version",
            )
            await self._ensure_mcp_plugin_installed(environment)
            return

        await self.ensure_system_dependencies(environment, ("curl", "ca_certificates"))
        install_url = os.environ.get("ALEX_INSTALL_URL", DEFAULT_INSTALL_URL).strip() or DEFAULT_INSTALL_URL
        args = self._install_channel_args()
        cmd = (
            f"curl -fsSL {shlex.quote(install_url)} | bash{args} && "
            'export PATH="$HOME/.local/bin:/usr/local/bin:$PATH" && '
            'if [ -x "$HOME/.local/bin/alex" ]; then ln -sf "$HOME/.local/bin/alex" /usr/local/bin/alex; fi && '
            "alex --version"
        )
        await self.exec_as_root(environment, command=cmd)
        await self._ensure_mcp_plugin_installed(environment)

    @override
    async def configure(self, environment: BaseEnvironment) -> None:
        if self._skip_install:
            await self._ensure_mcp_plugin_installed(environment)
        skills_cmd = self._build_register_skills_command()
        if skills_cmd:
            await self.exec_as_agent(environment, command=skills_cmd)
        mcp_cmd = self._build_register_mcp_servers_command()
        if mcp_cmd:
            await self.exec_as_agent(environment, command=mcp_cmd)

    def _resolved_model(self) -> str:
        raw = (self.model_name or self._get_env("ALEX_MODEL") or "alex").strip()
        if "/" in raw:
            prefix, rest = raw.split("/", 1)
            if prefix in ("openai", "litellm", "automagik", "alex"):
                return rest
        return raw

    def _resolved_thinking(self) -> str:
        return (
            (self.options.reasoning_effort if self.options else None)
            or self._get_env("ALEX_THINKING")
            or "high"
        ).strip() or "high"

    def _resolved_max_turns(self) -> int:
        if self.options and self.options.max_turns is not None:
            return self.options.max_turns
        raw = self._get_env("ALEX_MAX_TURNS")
        if raw is not None and raw.isdigit():
            return int(raw)
        return 400

    def _resolved_fast(self) -> bool:
        if self.options and self.options.fast:
            return True
        raw = (self._get_env("ALEX_FAST") or "").strip().lower()
        return raw in ("1", "true", "yes")

    @override
    @with_prompt_template
    async def run(
        self,
        instruction: str,
        environment: BaseEnvironment,
        context: AgentContext,
    ) -> None:
        self._last_instruction = instruction
        model = self._resolved_model()
        thinking = self._resolved_thinking()
        max_turns = self._resolved_max_turns()
        base_url = (
            self._get_env("ALEX_BASE_URL")
            or self._get_env("OPENAI_BASE_URL")
            or self._get_env("OPENAI_API_BASE")
            or "https://llm.automagik.si/v1"
        ).strip()
        api_key = (
            self._get_env("ALEX_API_KEY")
            or self._get_env("AUTOMAGIK_LLM_API_KEY")
            or self._get_env("OPENAI_API_KEY")
            or ""
        ).strip()

        run_env: dict[str, str] = {
            "ALEX_BASE_URL": base_url,
            "ALEX_SESSIONS_DIR": REMOTE_SESSIONS_DIR,
        }
        if api_key:
            run_env["ALEX_API_KEY"] = api_key

        effective_instruction = instruction
        pre_cmds: list[str] = []

        if self.skills_dir:
            run_env["ALEX_SKILLS_DIR"] = self.skills_dir
            skills_cmd = self._build_register_skills_command()
            if skills_cmd:
                pre_cmds.append(skills_cmd)
            if not await self._supports_native_skills(environment):
                fallback_skills = await self._build_fallback_skills_prompt_block(environment)
                if fallback_skills:
                    effective_instruction = f"{fallback_skills}\n\n{instruction}"

        if self.mcp_servers:
            run_env.update(self.mcp_header_env.env)
            mcp_cmd = self._build_register_mcp_servers_command()
            if mcp_cmd:
                pre_cmds.append(mcp_cmd)
            pre_cmds.append(
                'if command -v alex-mcp >/dev/null 2>&1; then '
                '  alex-mcp refresh --json >/dev/null 2>&1 || true; '
                'elif [ -x "$HOME/.alex/plugins/alex-mcp" ]; then '
                '  "$HOME/.alex/plugins/alex-mcp" refresh --json >/dev/null 2>&1 || true; '
                'fi'
            )

        extra_flags = (self._get_env("ALEX_EXTRA_FLAGS") or "").strip()
        fast_flag = " --fast" if self._resolved_fast() else ""
        flag_suffix = f"{fast_flag} {extra_flags}" if extra_flags else fast_flag
        pre_cmd_prefix = "".join(f"{step}; " for step in pre_cmds)

        # Prefer Harbor's bind-mounted `/logs/agent` so partial sessions survive mid-run timeouts;
        # fall back cleanly to `/tmp` on environments where `/logs/agent` is read-only or absent.
        cmd = (
            'export PATH="/usr/local/bin:$HOME/.local/bin:$PATH"; '
            f"{pre_cmd_prefix}"
            f'REPORT_PATH={shlex.quote(REMOTE_REPORT_PATH)}; '
            f'SESSIONS_DIR={shlex.quote(REMOTE_SESSIONS_DIR)}; '
            'if mkdir -p "$SESSIONS_DIR" 2>/dev/null && [ -w /logs/agent ]; then '
            '  export ALEX_SESSIONS_DIR="$SESSIONS_DIR"; '
            'else '
            f'  REPORT_PATH={shlex.quote(FALLBACK_REPORT_PATH)}; '
            f'  SESSIONS_DIR={shlex.quote(FALLBACK_SESSIONS_DIR)}; '
            '  mkdir -p "$SESSIONS_DIR"; '
            '  export ALEX_SESSIONS_DIR="$SESSIONS_DIR"; '
            'fi; '
            f"alex run --model {shlex.quote(model)} "
            f"--base-url {shlex.quote(base_url)} "
            f"--thinking {shlex.quote(thinking)} "
            f"--max-turns {max_turns} "
            '--output-json "$REPORT_PATH"'
            f"{flag_suffix} "
            f"-p {shlex.quote(effective_instruction)}"
        )
        await self.exec_as_agent(environment, command=cmd, env=run_env)
        await self._collect_artifacts_and_context(environment, context, instruction)

    def _find_local_session_jsonl(self, logs_dir: Path) -> Path | None:
        direct = logs_dir / "alex-session.jsonl"
        if direct.is_file():
            return direct
        candidates = sorted(
            logs_dir.glob("sessions/**/*.jsonl"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        return candidates[0] if candidates else None

    @override
    def convert_trajectory(self, logs_dir: Path) -> Trajectory | None:
        session_path = self._find_local_session_jsonl(logs_dir)
        if session_path is None:
            return None
        report: dict[str, Any] | None = None
        report_path = logs_dir / "alex-report.json"
        if report_path.is_file():
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
            except Exception as exc:
                logger.warning("Failed to parse alex-report.json at %s: %s", report_path, exc)
                report = None
        return convert_alex_session_to_atif(
            session_path,
            report=report,
            instruction=getattr(self, "_last_instruction", None),
            agent_version=self._version,
        )

    @override
    def populate_context_post_run(self, context: AgentContext) -> None:
        self._populate_from_local_logs(context, getattr(self, "_last_instruction", None))

    def _populate_from_local_logs(
        self,
        context: AgentContext,
        instruction: str | None,
        artifact_errors: list[str] | None = None,
    ) -> None:
        errors: list[str] = list(artifact_errors or [])
        report: dict[str, Any] | None = None
        local_report_path = self.logs_dir / "alex-report.json"
        if local_report_path.is_file():
            try:
                report = json.loads(local_report_path.read_text(encoding="utf-8"))
            except Exception as exc:
                msg = f"parse {local_report_path.name}: {exc}"
                logger.warning("Failed to parse local report %s: %s", local_report_path, exc)
                errors.append(msg)
                report = None

        session_jsonl_local = self._find_local_session_jsonl(self.logs_dir)
        traj_path = self.logs_dir / "trajectory.json"
        trajectory: Trajectory | None = None
        if session_jsonl_local is not None:
            trajectory = convert_alex_session_to_atif(
                session_jsonl_local,
                report=report,
                instruction=instruction,
                agent_version=self._version,
            )
            if trajectory is not None:
                traj_path.write_text(
                    format_trajectory_json(trajectory.to_json_dict()),
                    encoding="utf-8",
                )

        if report:
            usage = report.get("usage") or {}
            context.n_input_tokens = int(usage.get("prompt_tokens") or 0)
            context.n_cache_tokens = int(usage.get("cached_tokens") or 0)
            context.n_output_tokens = int(usage.get("completion_tokens") or 0)
            if context.metadata is None:
                context.metadata = {}
            context.metadata["alex_report"] = {
                "status": report.get("status"),
                "cap_exit_reason": report.get("cap_exit_reason"),
                "fast": report.get("fast"),
                "delivery_attempt": report.get("delivery_attempt"),
                "single_window_solved": report.get("single_window_solved"),
                "peak_context_tokens": report.get("peak_context_tokens"),
                "peak_context_pct": report.get("peak_context_pct"),
                "turns": report.get("turns"),
                "wall_ms": report.get("wall_ms"),
                "ttft_ms": report.get("ttft_ms"),
                "decode_tok_s": report.get("decode_tok_s"),
                "kv_cache_hit_pct": report.get("kv_cache_hit_pct"),
                "kv_thrash_turns": report.get("kv_thrash_turns"),
                "edit_stats": report.get("edit_stats"),
                "time_breakdown": report.get("time_breakdown"),
                "incident_stats": report.get("incident_stats"),
                "recovery_stats": report.get("recovery_stats"),
                "tool_stats": report.get("tool_stats"),
                "task_bench": report.get("task_bench"),
                "economics": report.get("economics"),
            }
        elif trajectory is not None and trajectory.final_metrics is not None:
            fm = trajectory.final_metrics
            context.n_input_tokens = fm.total_prompt_tokens
            context.n_cache_tokens = fm.total_cached_tokens
            context.n_output_tokens = fm.total_completion_tokens

        if errors:
            if context.metadata is None:
                context.metadata = {}
            context.metadata["alex_artifact_errors"] = errors

    async def _collect_artifacts_and_context(
        self,
        environment: BaseEnvironment,
        context: AgentContext,
        instruction: str,
    ) -> None:
        artifact_errors: list[str] = []
        local_report_path = self.logs_dir / "alex-report.json"
        if not local_report_path.is_file():
            download_errors: list[str] = []
            for remote_candidate in (REMOTE_REPORT_PATH, FALLBACK_REPORT_PATH):
                try:
                    await environment.download_file(remote_candidate, local_report_path)
                    if local_report_path.is_file():
                        download_errors.clear()
                        break
                except Exception as exc:
                    msg = f"download {remote_candidate}: {exc}"
                    logger.warning("Failed downloading remote report %s: %s", remote_candidate, exc)
                    download_errors.append(msg)
                    continue
            artifact_errors.extend(download_errors)
        if not local_report_path.is_file():
            try:
                res = await self.exec_as_agent(
                    environment,
                    command=(
                        f"cat {shlex.quote(REMOTE_REPORT_PATH)} 2>/dev/null "
                        f"|| cat {shlex.quote(FALLBACK_REPORT_PATH)} 2>/dev/null || true"
                    ),
                )
                raw = getattr(res, "stdout", None) or ""
                if raw.strip():
                    json.loads(raw)
                    local_report_path.write_text(raw, encoding="utf-8")
            except Exception as exc:
                msg = f"fallback cat/parse remote report: {exc}"
                logger.warning("Failed fallback reading/parsing remote report: %s", exc)
                artifact_errors.append(msg)

        if self._find_local_session_jsonl(self.logs_dir) is None and local_report_path.is_file():
            try:
                rep = json.loads(local_report_path.read_text(encoding="utf-8"))
                remote_log = rep.get("session_log")
                if isinstance(remote_log, str) and remote_log:
                    await environment.download_file(remote_log, self.logs_dir / "alex-session.jsonl")
            except Exception as exc:
                msg = f"download session_log: {exc}"
                logger.warning("Failed downloading session_log from report: %s", exc)
                artifact_errors.append(msg)

        self._populate_from_local_logs(context, instruction, artifact_errors=artifact_errors)
