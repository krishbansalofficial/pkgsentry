"""Sandbox entrypoint. Only ever runs inside the pkgsentry-sandbox container.

fetch <url> <hash_algo:hexdigest|-> <out_file.x>  network ON, downloads bytes only (XOR-neutered)
analyze <archive> <out_json> [--guarddog <eco>]   network OFF
batch <manifest.jsonl> [--guarddog]               network OFF, many archives (training data)
fetchbatch <manifest.jsonl>                       network ON, many downloads, no analysis
"""

import contextlib
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from .archive import ExtractionError, extract
from .neuter import dump_result, xor
from .static import analyze_tree

ALLOWED_HOSTS = {"registry.npmjs.org", "files.pythonhosted.org"}
MAX_DOWNLOAD = 100 * 1024 * 1024
SCRATCH = Path("/scratch")
PER_ITEM_TIMEOUT = 60


def fetch(url: str, expected: str, out: Path) -> None:
    u = urlparse(url)
    if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS:
        raise SystemExit(f"refusing to fetch from {u.hostname!r}")
    algo, _, digest = expected.partition(":") if expected != "-" else ("sha256", "", "")
    h = hashlib.new(algo)
    req = urllib.request.Request(url, headers={"User-Agent": "pkgsentry-sandbox"})  # noqa: S310  # https + allowlist checked above
    with urllib.request.urlopen(req, timeout=60) as r, out.open("wb") as f:  # noqa: S310  # https + host allowlist above
        n = 0
        while chunk := r.read(1 << 16):
            n += len(chunk)
            if n > MAX_DOWNLOAD:
                raise SystemExit("download too large")
            h.update(chunk)
            f.write(xor(chunk))  # stored neutered; only decoded in this container
    if digest and h.hexdigest() != digest:
        out.unlink()
        raise SystemExit(f"{algo} mismatch")
    print(json.dumps({"bytes": n, algo: h.hexdigest()}))


def fetch_batch(manifest: Path) -> None:
    """Training-corpus downloads: {"url", "hash", "out"} per line. Network ON, never analyzes."""
    base = manifest.parent
    ok = bad = 0
    for line in manifest.read_text().splitlines():
        item = json.loads(line)
        out = base / item["out"]
        if out.exists():
            continue
        out.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(os.devnull, "w") as devnull, contextlib.redirect_stdout(devnull):
                fetch(item["url"], item.get("hash") or "-", out)
            ok += 1
        except (SystemExit, OSError, ValueError) as e:
            bad += 1
            print(f"fetch failed {item['url']}: {e}", file=sys.stderr, flush=True)
        if (ok + bad) % 200 == 0:
            print(f"fetchbatch: {ok} ok {bad} failed", flush=True)
    print(f"fetchbatch: done {ok} ok {bad} failed", flush=True)


def run_guarddog(path: Path, ecosystem: str) -> dict:
    """Baseline A. GuardDog scans source statically (semgrep + yara); it does not run package code."""
    eco = "npm" if ecosystem == "npm" else "pypi"
    try:
        p = subprocess.run(  # noqa: S603  # fixed argv, no shell
            ["guarddog", eco, "scan", str(path), "--output-format", "json"],  # noqa: S607  # image-fixed PATH
            capture_output=True,
            text=True,
            timeout=PER_ITEM_TIMEOUT,
        )
        res = json.loads(p.stdout or "{}")
        issues = res.get("issues", 0)
        rules = sorted(k for k, v in (res.get("results") or {}).items() if v)
        return {"guarddog_issues": issues, "guarddog_rules": rules}
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError) as e:
        return {"guarddog_error": type(e).__name__}


def analyze(archive: Path, guarddog_eco: str | None = None, transform: str | None = None) -> dict:
    work = Path(tempfile.mkdtemp(dir=SCRATCH if SCRATCH.exists() else None))
    try:
        if archive.suffix == ".x":  # neutered live tarball -> decode into tmpfs scratch
            plain = work.parent / (work.name + ".pkg")
            plain.write_bytes(xor(archive.read_bytes()))
            archive = plain
        files = extract(archive, work)
        if transform:
            from . import transform as tf
            from .static import _package_root

            for d in [work, *[p for p in work.rglob("*") if p.is_dir()]]:
                d.chmod(0o755)
            changed = (
                tf.obfuscate(files)
                if transform == "obfuscate"
                else tf.hook_to_runtime(files, _package_root(files, work))
            )
            if not changed:
                return {"error": "transform not applicable"}
        result = analyze_tree(files, work)
        if guarddog_eco:
            result.update(run_guarddog(work, guarddog_eco))
        return result
    except ExtractionError as e:
        return {"error": str(e)}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _timeout(*_):
    raise TimeoutError


def batch(manifest: Path, guarddog: bool) -> None:
    base = manifest.parent
    signal.signal(signal.SIGALRM, _timeout)
    done = 0
    for line in manifest.read_text().splitlines():
        item = json.loads(line)
        out = base / item["out"]
        if out.exists() or not (base / item["in"]).exists():  # done, or download failed upstream
            continue
        out.parent.mkdir(parents=True, exist_ok=True)
        signal.alarm(PER_ITEM_TIMEOUT * (3 if guarddog else 1))
        try:
            res = analyze(
                base / item["in"], item.get("ecosystem") if guarddog else None, item.get("transform")
            )
        except TimeoutError:
            res = {"error": "timeout"}
        except Exception as e:  # one malformed sample must not kill the batch
            res = {"error": f"{type(e).__name__}: {str(e)[:200]}"}
        finally:
            signal.alarm(0)
        out.write_bytes(dump_result(res))
        done += 1
        if done % 200 == 0:
            print(f"batch: {done} analyzed", flush=True)
    print(f"batch: done ({done} new)", flush=True)


def main(argv: list[str]) -> None:
    cmd = argv[0]
    if cmd == "fetch":
        fetch(argv[1], argv[2], Path(argv[3]))
    elif cmd == "analyze":
        eco = argv[argv.index("--guarddog") + 1] if "--guarddog" in argv else None
        Path(argv[2]).write_bytes(dump_result(analyze(Path(argv[1]), eco)))
    elif cmd == "fetchbatch":
        fetch_batch(Path(argv[1]))
    elif cmd == "batch":
        batch(Path(argv[1]), "--guarddog" in argv)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
