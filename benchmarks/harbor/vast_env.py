"""Harbor 0.28+ custom environment running tasks on ephemeral Vast.ai GPU containers.

Designed for GPU-bound Terminal-Bench 4 tasks (e.g. H100 ``sm_90a`` CUDA/JAX/PyTorch
workloads) without requiring nested Docker or KVM VMs:

- Launches the exact official pinned task/verifier ``docker_image`` directly on a
  verified Vast.ai GPU container (never uses untrusted community templates).
- Supports Harbor's ``[verifier] environment_mode = "separate"`` transparently:
  Harbor provisions the agent container, collects declared artifacts + logs,
  destroys the agent container immediately in ``stop()``, then provisions the
  separate verifier container, uploads artifacts + hidden tests, collects
  ``/logs/verifier``, and destroys the verifier container immediately in ``stop()``.
- Queries the OCI image config (``User``, ``WorkingDir``, ``Env``, required CUDA)
  from the registry so SSH commands run with authentic Docker container semantics.
- Hard FinOps guardrails: explicit price cap (``max_dph``), machine exclusion list
  (excluding unhealthy hosts), automatic destroy on failed startup or error, and
  process-level ``atexit`` leak cleanup scoped strictly to instances created by
  this process.

Usage:
    PYTHONPATH=. harbor run \\
      -d terminal-bench/terminal-bench@4 \\
      -t math-eval-grader \\
      --env benchmarks.harbor.vast_env:VastEnvironment \\
      --agent-import-path benchmarks.harbor.alex_agent:AlexHarnessAgent \\
      --model openai/alex-bench-nvfp4 \\
      --ak local_bin=/path/to/alex \\
      --ak reasoning_effort=high \\
      --ak max_turns=400 \\
      --ek max_dph=3.50 \\
      --n-concurrent 1
"""

from __future__ import annotations

import asyncio
import atexit
import json
import logging
import math
import os
import re
import shlex
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar, override

from pydantic import Field, field_validator

from harbor.environments.base import BaseEnvironment, ExecResult
from harbor.environments.capabilities import (
    EnvironmentCapabilities,
    EnvironmentResourceCapabilities,
)
from harbor.environments.options import EnvironmentOptions
from harbor.models.task.config import EnvironmentConfig
from harbor.models.trial.paths import TrialPaths

_VALID_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CUDA_REQ_RE = re.compile(r"cuda>=([0-9]+(?:\.[0-9]+)?)")
_CUDA_VER_RE = re.compile(r"^([0-9]+\.[0-9]+)")
_FATAL_STATUS_PATTERNS = (
    "error:",
    "pull access denied",
    "manifest unknown",
    "no such image",
    "timed out waiting",
    "failed to create",
    "cannot start",
    "invalid reference format",
)
_FILE_MISSING_RC = 44

# Process-wide FinOps registry of ONLY instances created by this process.
_ACTIVE_INSTANCES_LOCK = threading.Lock()
_ACTIVE_INSTANCES: dict[int, str] = {}
_ATEXIT_REGISTERED = False


def _register_active_instance(instance_id: int, vastai_bin: str) -> None:
    global _ATEXIT_REGISTERED
    with _ACTIVE_INSTANCES_LOCK:
        _ACTIVE_INSTANCES[instance_id] = vastai_bin
        if not _ATEXIT_REGISTERED:
            atexit.register(_atexit_destroy_active_instances)
            _ATEXIT_REGISTERED = True


def _unregister_active_instance(instance_id: int) -> None:
    with _ACTIVE_INSTANCES_LOCK:
        _ACTIVE_INSTANCES.pop(instance_id, None)


def _atexit_destroy_active_instances() -> None:
    with _ACTIVE_INSTANCES_LOCK:
        remaining = list(_ACTIVE_INSTANCES.items())
        _ACTIVE_INSTANCES.clear()
    for instance_id, vastai_bin in remaining:
        try:
            subprocess.run(
                [vastai_bin, "destroy", "instance", str(instance_id), "--yes", "--raw"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
                check=False,
            )
        except Exception:
            pass


def _parse_str_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    raise ValueError(f"Expected comma-separated string or list, got {type(value).__name__}")


def _parse_int_list(value: Any) -> list[int]:
    if value is None or value == "":
        return []
    if isinstance(value, int):
        return [value]
    if isinstance(value, str):
        return [int(item.strip()) for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple, set)):
        return [int(item) for item in value]
    raise ValueError(f"Expected comma-separated ints or list, got {type(value).__name__}")


class VastEnvironmentOptions(EnvironmentOptions):
    """Typed Harbor CLI options (``--ek key=value``) for ``VastEnvironment``."""

    gpu_names: list[str] = Field(
        default_factory=lambda: ["H100_SXM", "H100_NVL"],
        description=(
            "Allowed Vast.ai GPU names (default: H100_SXM,H100_NVL to guarantee "
            "full HBM3 bandwidth and sm_90a Hopper support)."
        ),
    )
    max_dph: float = Field(
        default=3.50,
        gt=0.0,
        description="Maximum allowed total price per hour in USD.",
    )
    min_reliability: float = Field(
        default=0.97,
        ge=0.0,
        le=1.0,
        description="Minimum Vast.ai host reliability score.",
    )
    min_inet_down_mbps: float = Field(
        default=300.0,
        ge=0.0,
        description="Minimum host download bandwidth (Mbps) for fast image pulls.",
    )
    min_disk_gb: int = Field(
        default=80,
        ge=16,
        description="Minimum container disk allocation in GB.",
    )
    max_disk_gb: int = Field(
        default=200,
        ge=32,
        description="Maximum container disk allocation in GB (caps huge task storage_mb asks).",
    )
    exclude_machine_ids: list[int] = Field(
        default_factory=lambda: [158782],
        description="Vast.ai machine IDs to exclude (default excludes wedged host 158782).",
    )
    min_cuda: float | None = Field(
        default=None,
        description="Minimum host cuda_max_good version; auto-detected from OCI image if omitted.",
    )
    ssh_key_path: str | None = Field(
        default=None,
        description="Path to SSH private key registered on Vast.ai (defaults to ~/.ssh/id_ed25519).",
    )
    vastai_bin: str | None = Field(
        default=None,
        description="Path to the vastai CLI binary (auto-detected on PATH / ~/.local/bin/vastai).",
    )
    startup_timeout_sec: int = Field(
        default=480,
        ge=30,
        description="Maximum seconds to wait for container image pull + SSH readiness.",
    )
    max_offer_attempts: int = Field(
        default=4,
        ge=1,
        le=10,
        description="Maximum distinct Vast.ai hosts to attempt before failing start().",
    )
    label_prefix: str = Field(
        default="harbor-tb4",
        description="Instance label prefix for Vast.ai FinOps visibility.",
    )

    @field_validator("gpu_names", mode="before")
    @classmethod
    def _coerce_gpu_names(cls, v: Any) -> list[str]:
        return _parse_str_list(v)

    @field_validator("exclude_machine_ids", mode="before")
    @classmethod
    def _coerce_exclude_machines(cls, v: Any) -> list[int]:
        return _parse_int_list(v)


@dataclass(frozen=True)
class OciImageMetadata:
    """Subset of an OCI image's runtime config needed to emulate Docker exec over SSH."""

    user: str | None = None
    workdir: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    min_cuda: float | None = None


def parse_docker_image_ref(image_ref: str) -> tuple[str, str, str]:
    """Parse ``[registry/]repo[:tag][@sha256:...]`` into ``(registry, repo, reference)``.

    ``reference`` prefers the immutable ``@sha256:...`` digest when present.
    """
    ref = image_ref.strip()
    digest: str | None = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)

    first_slash = ref.find("/")
    if first_slash != -1 and (
        "." in ref[:first_slash] or ":" in ref[:first_slash] or ref[:first_slash] == "localhost"
    ):
        registry = ref[:first_slash]
        rest = ref[first_slash + 1 :]
    else:
        registry = "registry-1.docker.io"
        rest = ref

    tag = "latest"
    if ":" in rest:
        repo, tag = rest.rsplit(":", 1)
    else:
        repo = rest

    if registry in ("docker.io", "index.docker.io", "registry-1.docker.io"):
        registry = "registry-1.docker.io"
        if "/" not in repo:
            repo = f"library/{repo}"

    manifest_ref = digest if digest else tag
    return registry, repo, manifest_ref


def strip_digest_if_tagged(image_ref: str) -> str | None:
    """Return ``repo:tag`` when ``image_ref`` has both an explicit non-latest tag and ``@sha256:...``."""
    if "@" not in image_ref:
        return None
    before_digest = image_ref.split("@", 1)[0]
    last_segment = before_digest.rsplit("/", 1)[-1]
    if ":" in last_segment and not last_segment.endswith(":latest"):
        return before_digest
    return None


def parse_min_cuda_from_env(env: dict[str, str]) -> float | None:
    """Extract minimum host CUDA version (major.minor) from OCI image ENV vars."""
    candidates: list[float] = []
    req = env.get("NVIDIA_REQUIRE_CUDA", "")
    for match in _CUDA_REQ_RE.finditer(req):
        try:
            candidates.append(float(match.group(1)))
        except ValueError:
            pass
    ver = env.get("CUDA_VERSION", "")
    m = _CUDA_VER_RE.match(ver.strip())
    if m:
        try:
            candidates.append(float(m.group(1)))
        except ValueError:
            pass
    return max(candidates) if candidates else None


def fetch_oci_image_config(image_ref: str, *, timeout_sec: float = 15.0) -> OciImageMetadata:
    """Best-effort fetch of ``User``, ``WorkingDir``, ``Env``, and required CUDA from Docker Hub."""
    registry, repo, manifest_ref = parse_docker_image_ref(image_ref)
    if registry != "registry-1.docker.io":
        return OciImageMetadata()

    token_url = (
        "https://auth.docker.io/token?"
        + urllib.parse.urlencode(
            {"service": "registry.docker.io", "scope": f"repository:{repo}:pull"}
        )
    )
    with urllib.request.urlopen(token_url, timeout=timeout_sec) as resp:
        token = json.loads(resp.read())["token"]

    accept = ", ".join(
        [
            "application/vnd.docker.distribution.manifest.v2+json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
        ]
    )
    manifest_req = urllib.request.Request(
        f"https://registry-1.docker.io/v2/{repo}/manifests/{manifest_ref}",
        headers={"Authorization": f"Bearer {token}", "Accept": accept},
    )
    with urllib.request.urlopen(manifest_req, timeout=timeout_sec) as resp:
        manifest = json.loads(resp.read())

    if "manifests" in manifest:
        entries = manifest["manifests"]
        chosen = next(
            (
                e
                for e in entries
                if (e.get("platform") or {}).get("architecture") == "amd64"
                and (e.get("platform") or {}).get("os", "linux") == "linux"
            ),
            entries[0],
        )
        sub_req = urllib.request.Request(
            f"https://registry-1.docker.io/v2/{repo}/manifests/{chosen['digest']}",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": chosen.get("mediaType") or accept,
            },
        )
        with urllib.request.urlopen(sub_req, timeout=timeout_sec) as resp:
            manifest = json.loads(resp.read())

    config_digest = manifest["config"]["digest"]
    cfg_req = urllib.request.Request(
        f"https://registry-1.docker.io/v2/{repo}/blobs/{config_digest}",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(cfg_req, timeout=timeout_sec) as resp:
        cfg_blob = json.loads(resp.read())

    cfg = cfg_blob.get("config") or {}
    env_dict: dict[str, str] = {}
    for entry in cfg.get("Env") or []:
        if isinstance(entry, str) and "=" in entry:
            k, v = entry.split("=", 1)
            if _VALID_ENV_KEY_RE.match(k):
                env_dict[k] = v

    raw_user = cfg.get("User")
    user = str(raw_user).strip() if raw_user is not None and str(raw_user).strip() else None
    raw_wd = cfg.get("WorkingDir")
    workdir = str(raw_wd).strip() if raw_wd is not None and str(raw_wd).strip() else None
    min_cuda = parse_min_cuda_from_env(env_dict)
    return OciImageMetadata(user=user, workdir=workdir, env=env_dict, min_cuda=min_cuda)


def parse_etc_environment(text: str) -> dict[str, str]:
    """Parse ``/etc/environment`` lines into a clean key/value mapping."""
    out: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        if _VALID_ENV_KEY_RE.match(k):
            out[k] = v
    return out


def extract_ssh_endpoints(instance_info: dict[str, Any]) -> list[tuple[str, int, str]]:
    """Return ordered candidate ``(host, port, mode)`` SSH endpoints (direct first, proxy fallback)."""
    endpoints: list[tuple[str, int, str]] = []
    public_ip = instance_info.get("public_ipaddr")
    ports = instance_info.get("ports") or {}
    ssh_port_entries = ports.get("22/tcp") if isinstance(ports, dict) else None
    if public_ip and isinstance(ssh_port_entries, list) and ssh_port_entries:
        first = ssh_port_entries[0]
        if isinstance(first, dict) and first.get("HostPort"):
            try:
                endpoints.append((str(public_ip), int(first["HostPort"]), "direct"))
            except (TypeError, ValueError):
                pass
    ssh_host = instance_info.get("ssh_host")
    ssh_port = instance_info.get("ssh_port")
    if ssh_host and ssh_port:
        try:
            endpoints.append((str(ssh_host), int(ssh_port), "proxy"))
        except (TypeError, ValueError):
            pass
    return endpoints


def filter_and_rank_offers(
    offers: list[dict[str, Any]],
    *,
    max_dph: float,
    min_disk_gb: int,
    min_ram_mb: int,
    min_cpus: float,
    min_reliability: float,
    min_inet_down_mbps: float,
    min_cuda: float | None,
    exclude_machine_ids: set[int],
    allowed_gpu_names: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Client-side safety filter and deterministic ranking of Vast.ai offers."""
    allowed_norm = (
        {g.replace("_", " ").strip().lower() for g in allowed_gpu_names}
        if allowed_gpu_names
        else None
    )
    filtered: list[dict[str, Any]] = []
    for offer in offers:
        try:
            mid = int(offer.get("machine_id", -1))
            if mid in exclude_machine_ids:
                continue
            dph = float(offer.get("dph_total", 9999.0))
            if dph > max_dph:
                continue
            disk_space = float(offer.get("disk_space", 0.0))
            if disk_space < min_disk_gb:
                continue
            cpu_ram = float(offer.get("cpu_ram", 0.0))
            if cpu_ram < min_ram_mb:
                continue
            cpus = float(offer.get("cpu_cores_effective", 0.0))
            if cpus < min_cpus:
                continue
            rel = float(offer.get("reliability2", offer.get("reliability", 0.0)))
            if rel < min_reliability:
                continue
            down = float(offer.get("inet_down", 0.0))
            if down < min_inet_down_mbps:
                continue
            if min_cuda is not None:
                cuda = float(offer.get("cuda_max_good", 0.0))
                if cuda + 1e-6 < min_cuda:
                    continue
            if allowed_norm is not None:
                gname = str(offer.get("gpu_name", "")).replace("_", " ").strip().lower()
                if gname not in allowed_norm:
                    continue
            filtered.append(offer)
        except (TypeError, ValueError):
            continue

    # Prefer SXM/NVL cheap + reliable + fast download; deduplicate per machine_id.
    filtered.sort(
        key=lambda o: (
            float(o.get("dph_total", 9999.0)),
            -float(o.get("inet_down", 0.0)),
            -float(o.get("reliability2", 0.0)),
        )
    )
    deduped: list[dict[str, Any]] = []
    seen_machines: set[int] = set()
    for offer in filtered:
        mid = int(offer["machine_id"])
        if mid not in seen_machines:
            seen_machines.add(mid)
            deduped.append(offer)
    return deduped


def build_remote_exec_script(
    command: str,
    *,
    cwd: str,
    env: dict[str, str],
) -> bytes:
    """Build a self-contained POSIX shell script preserving exact env + cwd."""
    lines = ["set +e"]
    for key in sorted(env):
        if _VALID_ENV_KEY_RE.match(key):
            lines.append(f"export {key}={shlex.quote(str(env[key]))}")
    lines.append(f"cd {shlex.quote(cwd)} || exit 1")
    lines.append(command)
    return ("\n".join(lines) + "\n").encode("utf-8")


def _build_remote_runner_cmd(effective_user: str | int | None) -> str:
    """Return remote SSH command that reads a script from stdin into a 0600 temp file and runs it."""
    is_root = effective_user in (None, "", "root", 0, "0")
    if is_root:
        return (
            "TMP=$(mktemp /tmp/.harbor-exec.XXXXXX) && "
            "chmod 0600 \"$TMP\" && "
            "trap 'rm -f \"$TMP\"' EXIT && "
            "cat > \"$TMP\" && "
            "SH=$(command -v bash || command -v sh) && "
            "\"$SH\" \"$TMP\" < /dev/null"
        )
    target = shlex.quote(str(effective_user))
    return (
        "TMP=$(mktemp /tmp/.harbor-exec.XXXXXX) && "
        "trap 'rm -f \"$TMP\"' EXIT && "
        "cat > \"$TMP\" && "
        f"TARGET={target} && "
        "U_NAME=$(getent passwd \"$TARGET\" | cut -d: -f1); "
        "[ -n \"$U_NAME\" ] || U_NAME=\"$TARGET\"; "
        "chown \"$U_NAME\" \"$TMP\" && chmod 0600 \"$TMP\" && "
        "SH=$(command -v bash || command -v sh) && "
        "if command -v runuser >/dev/null 2>&1; then "
        "  runuser -u \"$U_NAME\" -- \"$SH\" \"$TMP\" < /dev/null; "
        "else "
        "  su -s \"$SH\" \"$U_NAME\" -c \"\\\"$SH\\\" \\\"$TMP\\\" < /dev/null\"; "
        "fi"
    )


class VastEnvironment(BaseEnvironment):
    """Harbor environment backed by ephemeral Vast.ai GPU containers over SSH."""

    options_model: ClassVar[type[EnvironmentOptions] | None] = VastEnvironmentOptions
    options: VastEnvironmentOptions

    def __init__(
        self,
        environment_dir: Path,
        environment_name: str,
        session_id: str,
        trial_paths: TrialPaths,
        task_env_config: EnvironmentConfig,
        logger: logging.Logger | None = None,
        *args: Any,
        **kwargs: Any,
    ):
        super().__init__(
            environment_dir=environment_dir,
            environment_name=environment_name,
            session_id=session_id,
            trial_paths=trial_paths,
            task_env_config=task_env_config,
            logger=logger,
            *args,
            **kwargs,
        )
        assert isinstance(self.options, VastEnvironmentOptions)
        self._vastai_bin = self._resolve_vastai_bin()
        self._ssh_key_path = self._resolve_ssh_key_path()
        self._instance_id: int | None = None
        self._instance_dph: float | None = None
        self._instance_machine_id: int | None = None
        self._instance_gpu_name: str | None = None
        self._started_monotonic: float | None = None
        self._ssh_host: str | None = None
        self._ssh_port: int | None = None
        self._ssh_mode: str | None = None
        self._image_meta: OciImageMetadata = OciImageMetadata()
        self._container_etc_env: dict[str, str] = {}

    @staticmethod
    @override
    def type() -> str:
        return "vast"

    @property
    @override
    def capabilities(self) -> EnvironmentCapabilities:
        return EnvironmentCapabilities(
            gpus=True,
            mounted=False,
        )

    @classmethod
    @override
    def resource_capabilities(cls) -> EnvironmentResourceCapabilities | None:
        return EnvironmentResourceCapabilities(
            cpu_request=True,
            memory_request=True,
            fractional_cpus=False,
        )

    @override
    def _validate_definition(self) -> None:
        if not self.task_env_config.docker_image:
            raise ValueError(
                f"VastEnvironment requires task_env_config.docker_image to be set "
                f"(environment_name={self.environment_name!r})."
            )

    def _resolve_vastai_bin(self) -> str:
        if self.options.vastai_bin:
            return self.options.vastai_bin
        found = shutil.which("vastai")
        if found:
            return found
        fallback = Path.home() / ".local" / "bin" / "vastai"
        if fallback.is_file():
            return str(fallback)
        raise FileNotFoundError(
            "vastai CLI not found on PATH or ~/.local/bin/vastai; install via `uv tool install vastai`."
        )

    def _resolve_ssh_key_path(self) -> str | None:
        if self.options.ssh_key_path:
            return self.options.ssh_key_path
        env_key = os.environ.get("VAST_SSH_KEY")
        if env_key:
            return env_key
        default_key = Path.home() / ".ssh" / "id_ed25519"
        if default_key.is_file():
            return str(default_key)
        return None

    async def _run_vastai(self, *args: str, timeout_sec: int = 60) -> tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            self._vastai_bin,
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise
        return (
            proc.returncode or 0,
            stdout_b.decode("utf-8", errors="replace"),
            stderr_b.decode("utf-8", errors="replace"),
        )

    def _ssh_base_argv(self, host: str, port: int) -> list[str]:
        argv = [
            "ssh",
            "-p",
            str(port),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=20",
            "-o",
            "ServerAliveInterval=30",
            "-o",
            "ServerAliveCountMax=6",
            "-o",
            "LogLevel=ERROR",
        ]
        if self._ssh_key_path:
            argv.extend(["-i", self._ssh_key_path])
        argv.append(f"root@{host}")
        return argv

    async def _ssh_run_raw(
        self,
        remote_cmd: str,
        *,
        host: str | None = None,
        port: int | None = None,
        stdin_data: bytes | None = None,
        timeout_sec: int | None = None,
    ) -> tuple[int, bytes, bytes]:
        target_host = host or self._ssh_host
        target_port = port or self._ssh_port
        if not target_host or not target_port:
            raise RuntimeError("VastEnvironment SSH endpoint is not connected; call start() first.")

        argv = [*self._ssh_base_argv(target_host, target_port), remote_cmd]
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(stdin_data),
                timeout=timeout_sec,
            )
        except asyncio.TimeoutError:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
            raise
        return proc.returncode or 0, stdout_b, stderr_b

    def _compute_disk_gb(self) -> int:
        storage_mb = self._effective_storage_mb or (30 * 1024)
        req_gb = math.ceil(storage_mb / 1024.0)
        return max(self.options.min_disk_gb, min(req_gb, self.options.max_disk_gb))

    def _compute_min_cpus(self) -> int:
        cpus = self._effective_cpus
        if cpus is None:
            return 4
        return max(4, int(math.ceil(float(cpus))))

    def _compute_min_ram_mb(self) -> int:
        mem_mb = self._effective_memory_mb
        if mem_mb is None:
            return 16 * 1024
        return max(16 * 1024, int(mem_mb))

    async def _search_offers(
        self,
        *,
        disk_gb: int,
        min_cpus: int,
        min_ram_mb: int,
        min_cuda: float | None,
        exclude_machine_ids: set[int],
    ) -> list[dict[str, Any]]:
        req_gpus = max(1, self._effective_gpus)
        gpu_clause = f"gpu_name in [{','.join(self.options.gpu_names)}]"
        min_ram_gb = math.ceil(min_ram_mb / 1024.0)
        parts = [
            gpu_clause,
            f"num_gpus={req_gpus}",
            "verified=true",
            "rented=false",
            f"reliability>={self.options.min_reliability}",
            f"inet_down>={self.options.min_inet_down_mbps}",
            f"disk_space>={disk_gb}",
            f"cpu_ram>={min_ram_gb}",
            f"cpu_cores_effective>={min_cpus}",
            f"dph<={self.options.max_dph}",
        ]
        if min_cuda is not None:
            parts.append(f"cuda_max_good>={min_cuda:.1f}")
        for mid in sorted(exclude_machine_ids):
            parts.append(f"machine_id!={mid}")

        query = " ".join(parts)
        rc, stdout, stderr = await self._run_vastai(
            "search", "offers", query, "-o", "dph+", "--raw", timeout_sec=45
        )
        if rc != 0:
            raise RuntimeError(f"vastai search offers failed (rc={rc}): {stderr or stdout}")
        try:
            raw_offers = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Failed to parse vastai search offers JSON: {stdout[:400]}") from exc
        if not isinstance(raw_offers, list):
            raise RuntimeError(f"Unexpected vastai search offers payload: {type(raw_offers)}")

        return filter_and_rank_offers(
            raw_offers,
            max_dph=self.options.max_dph,
            min_disk_gb=disk_gb,
            min_ram_mb=min_ram_mb,
            min_cpus=min_cpus,
            min_reliability=self.options.min_reliability,
            min_inet_down_mbps=self.options.min_inet_down_mbps,
            min_cuda=min_cuda,
            exclude_machine_ids=exclude_machine_ids,
            allowed_gpu_names=self.options.gpu_names,
        )

    async def _create_instance(
        self,
        offer_id: int,
        *,
        image_ref: str,
        disk_gb: int,
        label: str,
    ) -> int:
        candidates = [image_ref]
        fallback = strip_digest_if_tagged(image_ref)
        if fallback and fallback != image_ref:
            candidates.append(fallback)

        last_err = ""
        for idx, candidate_image in enumerate(candidates):
            rc, stdout, stderr = await self._run_vastai(
                "create",
                "instance",
                str(offer_id),
                "--image",
                candidate_image,
                "--disk",
                str(disk_gb),
                "--ssh",
                "--direct",
                "--onstart-cmd",
                "touch /root/.no_auto_tmux",
                "--cancel-unavail",
                "--label",
                label,
                "--raw",
                timeout_sec=60,
            )
            payload: dict[str, Any] = {}
            try:
                parsed = json.loads(stdout)
                if isinstance(parsed, dict):
                    payload = parsed
            except json.JSONDecodeError:
                pass

            if rc == 0 and payload.get("success") and payload.get("new_contract"):
                return int(payload["new_contract"])

            last_err = (stderr or stdout).strip()
            # Only retry with stripped digest if Vast explicitly rejected the @sha256 syntax.
            if idx == 0 and len(candidates) > 1 and (
                "sha256" in last_err.lower() or "image" in last_err.lower()
            ):
                self.logger.warning(
                    "Vast.ai create rejected pinned digest %s (%s); retrying immutable tag %s",
                    candidate_image,
                    last_err[:200],
                    candidates[1],
                )
                continue
            break

        raise RuntimeError(f"vastai create instance {offer_id} failed: {last_err[:400]}")

    async def _show_instance(self, instance_id: int) -> dict[str, Any] | None:
        rc, stdout, _ = await self._run_vastai(
            "show", "instance", str(instance_id), "--raw", timeout_sec=30
        )
        if rc != 0 or not stdout.strip():
            return None
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return None
        if isinstance(data, dict):
            if "instances" in data and isinstance(data["instances"], dict):
                return data["instances"]
            return data
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict) and int(item.get("id", -1)) == instance_id:
                    return item
        return None

    async def _destroy_instance(self, instance_id: int) -> None:
        last_err = ""
        for attempt in range(1, 4):
            try:
                rc, stdout, stderr = await self._run_vastai(
                    "destroy", "instance", str(instance_id), "--yes", "--raw", timeout_sec=45
                )
                if rc == 0:
                    _unregister_active_instance(instance_id)
                    return
                last_err = (stderr or stdout).strip()
            except Exception as exc:
                last_err = str(exc)
            await asyncio.sleep(2 * attempt)
        self.logger.error(
            "Failed to destroy Vast.ai instance %s after 3 attempts: %s",
            instance_id,
            last_err,
        )

    async def _wait_for_ssh_ready(self, instance_id: int) -> tuple[str, int, str]:
        deadline = time.monotonic() + self.options.startup_timeout_sec
        start_ts = time.monotonic()
        last_status = "unknown"
        while time.monotonic() < deadline:
            info = await self._show_instance(instance_id)
            if info:
                actual_status = str(info.get("actual_status") or "").lower()
                status_msg = str(info.get("status_msg") or "")
                last_status = f"actual_status={actual_status!r} status_msg={status_msg[:160]!r}"
                msg_low = status_msg.lower()
                if any(pat in msg_low for pat in _FATAL_STATUS_PATTERNS) and (
                    actual_status in ("exited", "stopped", "error", "created", "")
                    and (time.monotonic() - start_ts) > 20
                ):
                    raise RuntimeError(
                        f"Vast.ai instance {instance_id} entered fatal state: {last_status}"
                    )
                if actual_status == "running":
                    for host, port, mode in extract_ssh_endpoints(info):
                        try:
                            rc, _, _ = await self._ssh_run_raw(
                                "true", host=host, port=port, timeout_sec=15
                            )
                            if rc == 0:
                                return host, port, mode
                        except Exception:
                            continue
            await asyncio.sleep(5)
        raise TimeoutError(
            f"Timed out waiting {self.options.startup_timeout_sec}s for Vast.ai instance "
            f"{instance_id} SSH readiness ({last_status})"
        )

    def _effective_env(
        self,
        env: dict[str, str] | None,
        *,
        effective_user: str | int | None,
    ) -> dict[str, str]:
        merged: dict[str, str] = {}
        merged.update(self._container_etc_env)
        merged.update(self._image_meta.env)
        is_root = effective_user in (None, "", "root", 0, "0")
        if is_root and self._image_meta.user not in (None, "", "root", "0"):
            # Don't leak non-root image HOME=/home/agent into root commands.
            merged["HOME"] = "/root"
        harbor_env = self._merge_env(env)
        if harbor_env:
            merged.update(harbor_env)
        return merged

    def _effective_user_for_exec(self, user: str | int | None) -> str | int | None:
        resolved = self._resolve_user(user)
        if resolved is not None:
            return resolved
        return self._image_meta.user

    def _effective_cwd_for_exec(self, cwd: str | None) -> str:
        return cwd or self.task_env_config.workdir or self._image_meta.workdir or "/"

    @override
    async def start(self, force_build: bool) -> None:
        del force_build  # Pinned remote image is pulled directly by Vast.ai host.
        image_ref = self.task_env_config.docker_image
        if not image_ref:
            raise ValueError("VastEnvironment requires task_env_config.docker_image")

        try:
            self._image_meta = await asyncio.to_thread(fetch_oci_image_config, image_ref)
            self.logger.info(
                "OCI metadata for %s: user=%r workdir=%r min_cuda=%r env_keys=%d",
                self.session_id,
                self._image_meta.user,
                self._image_meta.workdir,
                self._image_meta.min_cuda,
                len(self._image_meta.env),
            )
        except Exception as exc:
            self.logger.warning(
                "Could not fetch OCI metadata for %s (%s); continuing with container defaults",
                image_ref,
                exc,
            )
            self._image_meta = OciImageMetadata()

        disk_gb = self._compute_disk_gb()
        min_cpus = self._compute_min_cpus()
        min_ram_mb = self._compute_min_ram_mb()
        min_cuda = (
            self.options.min_cuda
            if self.options.min_cuda is not None
            else self._image_meta.min_cuda
        )

        excluded = set(self.options.exclude_machine_ids)
        short_sid = re.sub(r"[^a-zA-Z0-9_-]", "-", self.session_id)[:36]
        label = f"{self.options.label_prefix}-{short_sid}"[:48]
        last_error: Exception | None = None

        for attempt in range(1, self.options.max_offer_attempts + 1):
            offers = await self._search_offers(
                disk_gb=disk_gb,
                min_cpus=min_cpus,
                min_ram_mb=min_ram_mb,
                min_cuda=min_cuda,
                exclude_machine_ids=excluded,
            )
            if not offers:
                raise RuntimeError(
                    f"No verified Vast.ai offers matching gpus={self.options.gpu_names} "
                    f"dph<=${self.options.max_dph:.2f} disk>={disk_gb}G ram>={min_ram_mb}MB "
                    f"cpus>={min_cpus} cuda>={min_cuda} excluded={sorted(excluded)}"
                )

            offer = offers[0]
            offer_id = int(offer["id"])
            machine_id = int(offer["machine_id"])
            dph = float(offer.get("dph_total", 0.0))
            gpu_name = str(offer.get("gpu_name", "GPU"))
            excluded.add(machine_id)

            self.logger.info(
                "Vast.ai attempt %d/%d for %s: offer=%d machine=%d gpu=%s dph=$%.3f/h disk=%dG",
                attempt,
                self.options.max_offer_attempts,
                self.session_id,
                offer_id,
                machine_id,
                gpu_name,
                dph,
                disk_gb,
            )

            instance_id: int | None = None
            try:
                instance_id = await self._create_instance(
                    offer_id,
                    image_ref=image_ref,
                    disk_gb=disk_gb,
                    label=label,
                )
                _register_active_instance(instance_id, self._vastai_bin)
                self._instance_id = instance_id
                self._instance_dph = dph
                self._instance_machine_id = machine_id
                self._instance_gpu_name = gpu_name
                self._started_monotonic = time.monotonic()

                host, port, mode = await self._wait_for_ssh_ready(instance_id)
                self._ssh_host = host
                self._ssh_port = port
                self._ssh_mode = mode

                # Capture /etc/environment fallback + ensure Harbor log/artifact dirs exist & writable.
                rc, etc_out, _ = await self._ssh_run_raw(
                    "cat /etc/environment 2>/dev/null || true", timeout_sec=20
                )
                if rc == 0 and etc_out:
                    self._container_etc_env = parse_etc_environment(
                        etc_out.decode("utf-8", errors="replace")
                    )

                prep_rc, _, prep_err = await self._ssh_run_raw(
                    "mkdir -p /logs/agent /logs/verifier /logs/artifacts /tests && "
                    "chmod 0777 /logs /logs/agent /logs/verifier /logs/artifacts /tests",
                    timeout_sec=20,
                )
                if prep_rc != 0:
                    raise RuntimeError(
                        f"Failed to prepare /logs dirs on instance {instance_id}: "
                        f"{prep_err.decode('utf-8', errors='replace')}"
                    )

                # Sanity-check GPU visibility on CUDA images (skip pure-Python images without nvidia-smi).
                if self._effective_gpus > 0:
                    gpu_rc, gpu_out, gpu_err = await self._ssh_run_raw(
                        "if command -v nvidia-smi >/dev/null 2>&1; then "
                        "  nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader; "
                        "else "
                        "  echo 'NO_NVIDIA_SMI'; "
                        "fi",
                        timeout_sec=30,
                    )
                    if gpu_rc != 0:
                        raise RuntimeError(
                            f"nvidia-smi failed on instance {instance_id}: "
                            f"{gpu_err.decode('utf-8', errors='replace')}"
                        )
                    self.logger.info(
                        "Vast.ai instance %d READY (%s %s:%d, gpu_probe=%s)",
                        instance_id,
                        mode,
                        host,
                        port,
                        gpu_out.decode("utf-8", errors="replace").strip(),
                    )
                return
            except Exception as exc:
                last_error = exc
                self.logger.warning(
                    "Vast.ai attempt %d failed on machine=%d instance=%s: %s — destroying immediately",
                    attempt,
                    machine_id,
                    instance_id,
                    exc,
                )
                if instance_id is not None:
                    await self._destroy_instance(instance_id)
                self._instance_id = None
                self._ssh_host = None
                self._ssh_port = None
                self._ssh_mode = None

        raise RuntimeError(
            f"All {self.options.max_offer_attempts} Vast.ai startup attempts failed for "
            f"{self.session_id}: {last_error}"
        )

    @override
    async def stop(self, delete: bool) -> None:
        instance_id = self._instance_id
        if instance_id is None:
            return
        elapsed = (
            time.monotonic() - self._started_monotonic
            if self._started_monotonic is not None
            else 0.0
        )
        est_usd = (self._instance_dph or 0.0) * (elapsed / 3600.0)
        self.logger.info(
            "Stopping Vast.ai instance %d (session=%s gpu=%s machine=%s elapsed=%.1fs est=$%.4f delete=%s)",
            instance_id,
            self.session_id,
            self._instance_gpu_name,
            self._instance_machine_id,
            elapsed,
            est_usd,
            delete,
        )
        # Always destroy Vast.ai instances on stop to uphold strict zero-leak FinOps,
        # unless delete=False was explicitly requested for interactive debugging.
        if delete:
            await self._destroy_instance(instance_id)
        else:
            _unregister_active_instance(instance_id)
        self._instance_id = None
        self._ssh_host = None
        self._ssh_port = None
        self._ssh_mode = None

    @override
    async def exec(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_sec: int | None = None,
        user: str | int | None = None,
    ) -> ExecResult:
        effective_user = self._effective_user_for_exec(user)
        effective_cwd = self._effective_cwd_for_exec(cwd)
        merged_env = self._effective_env(env, effective_user=effective_user)
        script_bytes = build_remote_exec_script(
            command, cwd=effective_cwd, env=merged_env
        )
        runner = _build_remote_runner_cmd(effective_user)
        rc, stdout_b, stderr_b = await self._ssh_run_raw(
            runner,
            stdin_data=script_bytes,
            timeout_sec=timeout_sec,
        )
        return ExecResult(
            stdout=stdout_b.decode("utf-8", errors="replace"),
            stderr=stderr_b.decode("utf-8", errors="replace"),
            return_code=rc,
        )

    @override
    async def upload_file(self, source_path: Path | str, target_path: str) -> None:
        src = Path(source_path)
        if not src.is_file():
            raise FileNotFoundError(f"Local source file not found: {src}")
        data = await asyncio.to_thread(src.read_bytes)
        mode = "0755" if (src.stat().st_mode & 0o111) else "0644"
        parent = os.path.dirname(target_path) or "/"
        cmd = (
            f"mkdir -p {shlex.quote(parent)} && "
            f"cat > {shlex.quote(target_path)} && "
            f"chmod {mode} {shlex.quote(target_path)}"
        )
        rc, _, stderr_b = await self._ssh_run_raw(cmd, stdin_data=data, timeout_sec=300)
        if rc != 0:
            raise RuntimeError(
                f"upload_file {src} -> {target_path} failed (rc={rc}): "
                f"{stderr_b.decode('utf-8', errors='replace')}"
            )

    @override
    async def download_file(self, source_path: str, target_path: Path | str) -> None:
        cmd = f"if [ ! -f {shlex.quote(source_path)} ]; then exit {_FILE_MISSING_RC}; fi; cat {shlex.quote(source_path)}"
        rc, stdout_b, stderr_b = await self._ssh_run_raw(cmd, timeout_sec=300)
        if rc == _FILE_MISSING_RC:
            raise FileNotFoundError(f"Remote file not found: {source_path}")
        if rc != 0:
            raise RuntimeError(
                f"download_file {source_path} -> {target_path} failed (rc={rc}): "
                f"{stderr_b.decode('utf-8', errors='replace')}"
            )
        dst = Path(target_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        await asyncio.to_thread(dst.write_bytes, stdout_b)

    @override
    async def upload_dir(self, source_dir: Path | str, target_dir: str) -> None:
        src = Path(source_dir)
        if not src.is_dir():
            raise FileNotFoundError(f"Local source directory not found: {src}")
        tar_proc = await asyncio.create_subprocess_exec(
            "tar",
            "-czf",
            "-",
            "-C",
            str(src),
            ".",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        tar_bytes, tar_err = await tar_proc.communicate()
        if tar_proc.returncode != 0:
            raise RuntimeError(
                f"Local tar pack of {src} failed: {tar_err.decode('utf-8', errors='replace')}"
            )
        remote_cmd = (
            f"mkdir -p {shlex.quote(target_dir)} && "
            f"tar -xzf - -C {shlex.quote(target_dir)}"
        )
        rc, _, stderr_b = await self._ssh_run_raw(
            remote_cmd, stdin_data=tar_bytes, timeout_sec=600
        )
        if rc != 0:
            raise RuntimeError(
                f"upload_dir {src} -> {target_dir} failed (rc={rc}): "
                f"{stderr_b.decode('utf-8', errors='replace')}"
            )

    @override
    async def download_dir(self, source_dir: str, target_dir: Path | str) -> None:
        dst = Path(target_dir)
        dst.mkdir(parents=True, exist_ok=True)
        remote_cmd = (
            f"if [ ! -d {shlex.quote(source_dir)} ]; then exit {_FILE_MISSING_RC}; fi; "
            f"tar -czf - -C {shlex.quote(source_dir)} ."
        )
        rc, tar_bytes, stderr_b = await self._ssh_run_raw(remote_cmd, timeout_sec=600)
        if rc == _FILE_MISSING_RC:
            raise FileNotFoundError(f"Remote directory not found: {source_dir}")
        if rc != 0:
            raise RuntimeError(
                f"download_dir {source_dir} -> {dst} failed (rc={rc}): "
                f"{stderr_b.decode('utf-8', errors='replace')}"
            )
        if not tar_bytes:
            return
        untar_proc = await asyncio.create_subprocess_exec(
            "tar",
            "-xzf",
            "-",
            "--no-same-owner",
            "-C",
            str(dst),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, untar_err = await untar_proc.communicate(tar_bytes)
        if untar_proc.returncode != 0:
            raise RuntimeError(
                f"Local tar unpack into {dst} failed: "
                f"{untar_err.decode('utf-8', errors='replace')}"
            )
