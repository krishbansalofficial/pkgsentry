"""Host-side launcher for the sandbox container. The host never unpacks or opens package bytes."""

import json
import subprocess
import uuid
from pathlib import Path

from analyzer.neuter import load_result
from pkgsentry_core.config import settings


def docker_args(work: Path, network: bool, cpus: str = "1", memory: str = "1g") -> list[str]:
    """Isolation flags. Kept in one function so the isolation tests can assert on them."""
    return [
        "docker",
        "run",
        "--rm",
        "--name",
        f"pkgsentry-sbx-{uuid.uuid4().hex[:12]}",
        "--network",
        "bridge" if network else "none",
        "--read-only",
        "--tmpfs",
        "/scratch:rw,noexec,nosuid,nodev,size=768m",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=256m",  # noqa: S108  # tmpfs inside the container, not the host
        "--user",
        "10001:10001",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "256",
        "--cpus",
        cpus,
        "--memory",
        memory,
        "--memory-swap",
        memory,
        "-v",
        f"{work.resolve()}:/work:rw",
        settings().sandbox_image,
    ]


def _run(args: list[str], timeout: int) -> subprocess.CompletedProcess:
    name = args[args.index("--name") + 1]
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)  # noqa: S603  # fixed argv, no shell
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True)  # noqa: S603, S607
        raise


def fetch(work: Path, url: str, expected_hash: str, filename: str = "pkg.x") -> dict:
    p = _run(
        docker_args(work, network=True) + ["fetch", url, expected_hash or "-", f"/work/{filename}"],
        settings().sandbox_timeout_s,
    )
    if p.returncode != 0:
        raise RuntimeError(f"sandbox fetch failed: {p.stderr.strip()[-500:]}")
    return json.loads(p.stdout.strip().splitlines()[-1])


def analyze(work: Path, filename: str = "pkg.x", guarddog_eco: str | None = None) -> dict:
    extra = ["--guarddog", guarddog_eco] if guarddog_eco else []
    p = _run(
        docker_args(work, network=False) + ["analyze", f"/work/{filename}", "/work/result.json.z", *extra],
        settings().sandbox_timeout_s,
    )
    if p.returncode != 0:
        raise RuntimeError(f"sandbox analyze failed: {p.stderr.strip()[-500:]}")
    return load_result((work / "result.json.z").read_bytes())


def batch(
    work: Path,
    manifest: str = "manifest.jsonl",
    guarddog: bool = False,
    cpus: str = "2",
    timeout: int = 6 * 3600,
) -> str:
    args = (
        docker_args(work, network=False, cpus=cpus, memory="2g")
        + ["batch", f"/work/{manifest}"]
        + (["--guarddog"] if guarddog else [])
    )
    p = _run(args, timeout)
    if p.returncode != 0:
        raise RuntimeError(f"sandbox batch failed: {p.stderr.strip()[-800:]}")
    return p.stdout


def fetch_batch(work: Path, manifest: str, timeout: int = 12 * 3600) -> str:
    """Training-corpus downloads (network ON, no analysis in this container)."""
    p = _run(docker_args(work, network=True) + ["fetchbatch", f"/work/{manifest}"], timeout)
    if p.returncode != 0:
        raise RuntimeError(f"sandbox fetchbatch failed: {p.stderr.strip()[-800:]}")
    return p.stdout
