"""Unit tests for benchmarks.harbor.vast_env (zero network / zero Vast.ai spend)."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harbor.environments.factory import EnvironmentFactory  # noqa: E402
from harbor.models.task.config import EnvironmentConfig  # noqa: E402
from harbor.models.trial.paths import TrialPaths  # noqa: E402

from benchmarks.harbor import vast_env  # noqa: E402
from benchmarks.harbor.vast_env import (  # noqa: E402
    OciImageMetadata,
    VastEnvironment,
    VastEnvironmentOptions,
    _build_remote_runner_cmd,
    build_remote_exec_script,
    extract_ssh_endpoints,
    filter_and_rank_offers,
    parse_docker_image_ref,
    parse_etc_environment,
    parse_min_cuda_from_env,
    strip_digest_if_tagged,
)


class VastEnvHelpersTests(unittest.TestCase):
    def test_factory_import_and_options_parsing(self) -> None:
        cls = EnvironmentFactory.get_environment_class(
            import_path="benchmarks.harbor.vast_env:VastEnvironment"
        )
        self.assertIs(cls, VastEnvironment)
        opts = cls.parse_options(
            {
                "gpu_names": "H100_SXM, H100_NVL",
                "exclude_machine_ids": "158782,999999",
                "max_dph": 3.25,
                "max_disk_gb": 180,
            }
        )
        assert isinstance(opts, VastEnvironmentOptions)
        self.assertEqual(opts.gpu_names, ["H100_SXM", "H100_NVL"])
        self.assertEqual(opts.exclude_machine_ids, [158782, 999999])
        self.assertAlmostEqual(opts.max_dph, 3.25)
        self.assertEqual(opts.max_disk_gb, 180)

    def test_parse_docker_image_ref_and_digest_strip(self) -> None:
        img = (
            "harborframework/terminal-bench:fp8-rmsnorm-gemm-environment-c6108b9484d3fcde"
            "@sha256:2ff70c4fda8432085a4df9bb6565c309058077de0b93d827ed68c1cede55e055"
        )
        reg, repo, ref = parse_docker_image_ref(img)
        self.assertEqual(reg, "registry-1.docker.io")
        self.assertEqual(repo, "harborframework/terminal-bench")
        self.assertTrue(ref.startswith("sha256:2ff70c4f"))
        self.assertEqual(
            strip_digest_if_tagged(img),
            "harborframework/terminal-bench:fp8-rmsnorm-gemm-environment-c6108b9484d3fcde",
        )
        self.assertIsNone(strip_digest_if_tagged("python:latest@sha256:abc"))
        self.assertIsNone(strip_digest_if_tagged("python@sha256:abc"))

        reg2, repo2, ref2 = parse_docker_image_ref("ubuntu:24.04")
        self.assertEqual((reg2, repo2, ref2), ("registry-1.docker.io", "library/ubuntu", "24.04"))

    def test_parse_min_cuda_and_etc_env(self) -> None:
        env = {
            "CUDA_VERSION": "13.2.1",
            "NVIDIA_REQUIRE_CUDA": "cuda>=13.2 brand=unknown,driver>=535",
        }
        self.assertAlmostEqual(parse_min_cuda_from_env(env) or 0.0, 13.2)
        self.assertIsNone(parse_min_cuda_from_env({"PATH": "/usr/bin"}))

        parsed = parse_etc_environment(
            '# comment\nPATH="/usr/local/bin:/usr/bin"\nexport FOO=bar\nBAD-KEY=1\n'
        )
        self.assertEqual(parsed, {"PATH": "/usr/local/bin:/usr/bin", "FOO": "bar"})

    def test_filter_and_rank_offers_excludes_wedged_and_enforces_caps(self) -> None:
        offers = [
            # Excluded wedged machine
            {
                "id": 1,
                "machine_id": 158782,
                "gpu_name": "H100 NVL",
                "dph_total": 2.10,
                "disk_space": 500,
                "cpu_ram": 128 * 1024,
                "cpu_cores_effective": 32,
                "reliability2": 0.99,
                "inet_down": 2000,
                "cuda_max_good": 13.3,
            },
            # Over price cap
            {
                "id": 2,
                "machine_id": 200001,
                "gpu_name": "H100 SXM",
                "dph_total": 4.20,
                "disk_space": 500,
                "cpu_ram": 128 * 1024,
                "cpu_cores_effective": 32,
                "reliability2": 0.99,
                "inet_down": 2000,
                "cuda_max_good": 13.3,
            },
            # CUDA too old for fp8-rmsnorm-gemm (13.2)
            {
                "id": 3,
                "machine_id": 200002,
                "gpu_name": "H100 SXM",
                "dph_total": 2.20,
                "disk_space": 500,
                "cpu_ram": 128 * 1024,
                "cpu_cores_effective": 32,
                "reliability2": 0.99,
                "inet_down": 2000,
                "cuda_max_good": 12.8,
            },
            # Valid offer B (cheaper)
            {
                "id": 4,
                "machine_id": 200003,
                "gpu_name": "H100 SXM",
                "dph_total": 2.40,
                "disk_space": 600,
                "cpu_ram": 128 * 1024,
                "cpu_cores_effective": 24,
                "reliability2": 0.997,
                "inet_down": 700,
                "cuda_max_good": 13.2,
            },
            # Duplicate machine_id (should be deduped away)
            {
                "id": 5,
                "machine_id": 200003,
                "gpu_name": "H100 SXM",
                "dph_total": 2.45,
                "disk_space": 600,
                "cpu_ram": 128 * 1024,
                "cpu_cores_effective": 24,
                "reliability2": 0.997,
                "inet_down": 700,
                "cuda_max_good": 13.2,
            },
            # Valid offer C (slightly pricier)
            {
                "id": 6,
                "machine_id": 200004,
                "gpu_name": "H100 NVL",
                "dph_total": 2.80,
                "disk_space": 2000,
                "cpu_ram": 190 * 1024,
                "cpu_cores_effective": 28,
                "reliability2": 0.985,
                "inet_down": 5000,
                "cuda_max_good": 13.3,
            },
        ]
        ranked = filter_and_rank_offers(
            offers,
            max_dph=3.50,
            min_disk_gb=80,
            min_ram_mb=16 * 1024,
            min_cpus=8,
            min_reliability=0.97,
            min_inet_down_mbps=300,
            min_cuda=13.2,
            exclude_machine_ids={158782},
            allowed_gpu_names=["H100_SXM", "H100_NVL"],
        )
        self.assertEqual([o["id"] for o in ranked], [4, 6])

    def test_extract_ssh_endpoints_prefers_direct(self) -> None:
        info = {
            "public_ipaddr": "198.51.100.10",
            "ports": {"22/tcp": [{"HostIp": "0.0.0.0", "HostPort": "42022"}]},
            "ssh_host": "ssh5.vast.ai",
            "ssh_port": 14486,
        }
        self.assertEqual(
            extract_ssh_endpoints(info),
            [("198.51.100.10", 42022, "direct"), ("ssh5.vast.ai", 14486, "proxy")],
        )

    def test_exec_script_and_runner_generation(self) -> None:
        script = build_remote_exec_script(
            "echo $TORCH_CUDA_ARCH_LIST",
            cwd="/app",
            env={"TORCH_CUDA_ARCH_LIST": "9.0a", "BAD-KEY": "ignored"},
        ).decode("utf-8")
        self.assertIn("export TORCH_CUDA_ARCH_LIST=9.0a", script)
        self.assertNotIn("BAD-KEY", script)
        self.assertIn("cd /app || exit 1", script)

        root_cmd = _build_remote_runner_cmd(None)
        self.assertNotIn("runuser", root_cmd)
        agent_cmd = _build_remote_runner_cmd("agent")
        self.assertIn("runuser", agent_cmd)
        self.assertIn("TARGET=agent", agent_cmd)


class VastEnvLifecycleTests(unittest.TestCase):
    def _make_env(self, tmpdir: Path, **extra_kwargs) -> VastEnvironment:
        trial_paths = TrialPaths(trial_dir=tmpdir / "trial")
        trial_paths.mkdir()
        env_dir = tmpdir / "env"
        env_dir.mkdir(parents=True, exist_ok=True)
        cfg = EnvironmentConfig(
            docker_image="harborframework/terminal-bench:fp8-rmsnorm-gemm-environment-c6108b9484d3fcde@sha256:2ff70c4fda8432085a4df9bb6565c309058077de0b93d827ed68c1cede55e055",
            cpus=4,
            memory_mb=16384,
            storage_mb=1024000,
            gpus=1,
        )
        return VastEnvironment(
            environment_dir=env_dir,
            environment_name="fp8-rmsnorm-gemm",
            session_id="fp8__abc__env",
            trial_paths=trial_paths,
            task_env_config=cfg,
            vastai_bin="/usr/bin/true",
            max_disk_gb=200,
            **extra_kwargs,
        )

    def test_disk_clamp_and_lifecycle_with_auto_destroy_retry(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                env = self._make_env(Path(td), max_offer_attempts=2)
                self.assertEqual(env._compute_disk_gb(), 200)
                self.assertTrue(env.capabilities.gpus)
                self.assertFalse(env.capabilities.mounted)

                offers_payload = [
                    {
                        "id": 1001,
                        "machine_id": 5001,
                        "gpu_name": "H100 SXM",
                        "dph_total": 2.40,
                        "disk_space": 600,
                        "cpu_ram": 128 * 1024,
                        "cpu_cores_effective": 24,
                        "reliability2": 0.997,
                        "inet_down": 1000,
                        "cuda_max_good": 13.2,
                    },
                    {
                        "id": 1002,
                        "machine_id": 5002,
                        "gpu_name": "H100 NVL",
                        "dph_total": 2.80,
                        "disk_space": 1000,
                        "cpu_ram": 190 * 1024,
                        "cpu_cores_effective": 28,
                        "reliability2": 0.99,
                        "inet_down": 4000,
                        "cuda_max_good": 13.3,
                    },
                ]
                destroyed_ids: list[str] = []
                created_count = 0

                async def fake_vastai(*args: str, timeout_sec: int = 60):
                    nonlocal created_count
                    if args[:2] == ("search", "offers"):
                        return 0, json.dumps(offers_payload), ""
                    if args[:2] == ("create", "instance"):
                        self.assertIn("--onstart-cmd", args)
                        self.assertIn("touch /root/.no_auto_tmux", args)
                        created_count += 1
                        return 0, json.dumps({"success": True, "new_contract": 9000 + created_count}), ""
                    if args[:2] == ("show", "instance"):
                        cid = int(args[2])
                        if cid == 9001:
                            # Simulate broken host on attempt 1 -> should destroy 9001 and retry 1002!
                            return 0, json.dumps(
                                {
                                    "id": 9001,
                                    "actual_status": "running",
                                    "public_ipaddr": "198.51.100.1",
                                    "ports": {"22/tcp": [{"HostPort": "22001"}]},
                                }
                            ), ""
                        return 0, json.dumps(
                            {
                                "id": 9002,
                                "actual_status": "running",
                                "public_ipaddr": "198.51.100.2",
                                "ports": {"22/tcp": [{"HostPort": "22002"}]},
                            }
                        ), ""
                    if args[:2] == ("destroy", "instance"):
                        destroyed_ids.append(args[2])
                        return 0, json.dumps({"success": True}), ""
                    raise AssertionError(f"Unexpected vastai call: {args}")

                async def fake_ssh(remote_cmd: str, *, host=None, port=None, stdin_data=None, timeout_sec=None):
                    eff_host = host or env._ssh_host
                    if eff_host == "198.51.100.1" and "nvidia-smi" in remote_cmd:
                        return 1, b"", b"NVIDIA-SMI has failed"
                    if "nvidia-smi" in remote_cmd:
                        return 0, b"NVIDIA H100 80GB HBM3, 595.91.07, 81559 MiB\n", b""
                    if "cat /etc/environment" in remote_cmd:
                        return 0, b"LANG=C.UTF-8\n", b""
                    if "if [ ! -f" in remote_cmd and "/missing.txt" in remote_cmd:
                        return 44, b"", b""
                    if "if [ ! -f" in remote_cmd and "/app/out.txt" in remote_cmd:
                        return 0, b"hello-h100", b""
                    return 0, b"ok", b""

                meta = OciImageMetadata(
                    user="agent",
                    workdir="/app",
                    env={"TORCH_CUDA_ARCH_LIST": "9.0a", "HOME": "/home/agent"},
                    min_cuda=13.2,
                )
                with (
                    patch.object(vast_env, "fetch_oci_image_config", return_value=meta),
                    patch.object(env, "_run_vastai", side_effect=fake_vastai),
                    patch.object(env, "_ssh_run_raw", side_effect=fake_ssh) as mock_ssh,
                ):
                    await env.start(force_build=False)
                    # First broken instance 9001 MUST have been destroyed immediately!
                    self.assertEqual(destroyed_ids, ["9001"])
                    self.assertEqual(env._instance_id, 9002)
                    self.assertIn(9002, vast_env._ACTIVE_INSTANCES)

                    # Exec should inherit OCI user 'agent', workdir '/app', and env TORCH_CUDA_ARCH_LIST.
                    res = await env.exec("nvcc --version")
                    self.assertEqual(res.return_code, 0)
                    last_call = mock_ssh.call_args
                    self.assertIn("TARGET=agent", last_call.args[0])
                    sent_script = last_call.kwargs["stdin_data"].decode("utf-8")
                    self.assertIn("TORCH_CUDA_ARCH_LIST=9.0a", sent_script)
                    self.assertIn("HOME=/home/agent", sent_script)
                    self.assertIn("cd /app || exit 1", sent_script)

                    # Root exec overrides HOME to /root.
                    await env.exec("id", user="root")
                    root_script = mock_ssh.call_args.kwargs["stdin_data"].decode("utf-8")
                    self.assertIn("HOME=/root", root_script)

                    # download_file raises FileNotFoundError on missing remote path.
                    with self.assertRaises(FileNotFoundError):
                        await env.download_file("/missing.txt", Path(td) / "nope.txt")

                    dst = Path(td) / "out.txt"
                    await env.download_file("/app/out.txt", dst)
                    self.assertEqual(dst.read_text(), "hello-h100")

                    await env.stop(delete=True)
                    self.assertEqual(destroyed_ids, ["9001", "9002"])
                    self.assertNotIn(9002, vast_env._ACTIVE_INSTANCES)
                    self.assertIsNone(env._instance_id)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
