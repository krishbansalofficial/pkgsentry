"""Sandbox isolation. Flag tests always run; container tests need docker + the built image."""

import shutil
import subprocess
from pathlib import Path

import pytest

from pkgsentry_worker import sandbox


def test_isolation_flags_analyze():
    a = sandbox.docker_args(Path("."), network=False)
    joined = " ".join(a)
    assert a[a.index("--network") + 1] == "none"
    for flag in (
        "--read-only",
        "--cap-drop ALL",
        "--security-opt no-new-privileges",
        "--user 10001:10001",
        "--pids-limit",
        "--memory",
        "--cpus",
    ):
        assert flag in joined, flag
    assert sum(1 for x in a if x == "-v") == 1  # exactly one host mount
    assert "noexec" in a[a.index("--tmpfs") + 1]


def test_fetch_is_the_only_networked_phase():
    a = sandbox.docker_args(Path("."), network=True)
    assert a[a.index("--network") + 1] == "bridge"


def _image_ok() -> bool:
    if not shutil.which("docker"):
        return False
    return (
        subprocess.run(
            ["docker", "image", "inspect", "pkgsentry-sandbox:latest"], capture_output=True
        ).returncode
        == 0
    )  # noqa: S603, S607


docker = pytest.mark.skipif(not _image_ok(), reason="docker / sandbox image unavailable")


def run_in_sandbox(tmp_path: Path, code: str) -> subprocess.CompletedProcess:
    tmp_path.chmod(0o777)  # sandbox uid 10001 vs pytest's 0700 tmp_path on Linux
    args = sandbox.docker_args(tmp_path, network=False)
    image = args.pop()
    return subprocess.run(
        [*args, "--entrypoint", "python", image, "-c", code], capture_output=True, text=True, timeout=60
    )  # noqa: S603


@pytest.mark.docker
@docker
def test_container_has_no_network(tmp_path):
    p = run_in_sandbox(
        tmp_path,
        "import socket\ntry:\n socket.create_connection(('1.1.1.1', 53), timeout=3); print('CONNECTED')\nexcept OSError as e: print('BLOCKED', e)",
    )
    assert "BLOCKED" in p.stdout, p.stdout + p.stderr


@pytest.mark.docker
@docker
def test_container_root_fs_read_only_and_non_root(tmp_path):
    p = run_in_sandbox(
        tmp_path,
        "import os\nprint('uid', os.getuid())\ntry:\n open('/etc/x','w'); print('WROTE')\nexcept OSError: print('RO')",
    )
    assert "uid 10001" in p.stdout and "RO" in p.stdout


@pytest.mark.docker
@docker
def test_tmpfs_is_noexec(tmp_path):
    p = run_in_sandbox(
        tmp_path,
        "import os,subprocess\nopen('/scratch/x.sh','w').write('#!/bin/sh\\necho RAN')\nos.chmod('/scratch/x.sh',0o755)\n"
        "try:\n print(subprocess.run(['/scratch/x.sh'],capture_output=True,text=True).stdout)\nexcept PermissionError: print('NOEXEC')",
    )
    assert "NOEXEC" in p.stdout and "RAN" not in p.stdout


@pytest.mark.docker
@docker
def test_only_work_mount_visible(tmp_path):
    (tmp_path / "marker").write_text("hi")
    p = run_in_sandbox(
        tmp_path, "import os\nprint(sorted(os.listdir('/work')))\nprint(os.path.exists('/mnt/c'))"
    )
    assert "['marker']" in p.stdout and "False" in p.stdout


@pytest.mark.docker
@docker
def test_analyze_end_to_end_without_network(tmp_path):
    import io
    import json
    import tarfile

    from analyzer.neuter import xor

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in {
            "package/package.json": json.dumps(
                {"name": "t", "scripts": {"postinstall": "node i.js"}}
            ).encode(),
            "package/i.js": b"require('child_process').exec('id')",
        }.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    (tmp_path / "pkg.x").write_bytes(xor(buf.getvalue()))
    tmp_path.chmod(0o733)  # same as the worker's job dirs: uid 10001 can write the result, not list
    r = sandbox.analyze(tmp_path)
    assert r["features"]["has_install_hook"] == 1 and r["features"]["install_child_process"] >= 1


@pytest.mark.docker
@docker
def test_fetch_refuses_non_registry_hosts(tmp_path):
    with pytest.raises(RuntimeError, match="refusing"):
        sandbox.fetch(tmp_path, "https://example.com/evil.tgz", "-")
