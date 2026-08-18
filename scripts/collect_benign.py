"""Build the benign + hard-negative corpus manifest (metadata JSON only on the host).

Sources (label 0):
  top      random sample of the top-10k packages per ecosystem
  random   ordinary packages (npm: random historical _changes windows; PyPI: random /simple names)
  hard     legit packages that look scary: native builds, binary-downloading installers, telemetry,
           minified/obfuscated bundles, credential/cookie tooling. Curated list + every top-10k npm
           package whose chosen version has an install hook.
For each package we pick a random version published in the corpus window, so benign dates span the same
period as the malware (needed for honest time-based splits). Names in OSV MAL or the Datadog manifests
are excluded. Downloads happen later in the sandbox (`fetchbatch`); analysis in `batch`.

Usage: python scripts/collect_benign.py [n_top] [n_random]
"""

import asyncio
import json
import random
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

import httpx

from pkgsentry_core import db
from pkgsentry_worker import npm, pypi
from pkgsentry_worker.http import UA, get_json

WINDOW = (datetime(2021, 6, 1, tzinfo=UTC), datetime(2026, 11, 15, tzinfo=UTC))
MAX_BYTES = 25 * 1024 * 1024
ROOT = Path("data/raw")
HARD = {
    "npm": [
        "esbuild",
        "@swc/core",
        "sharp",
        "puppeteer",
        "electron",
        "node-sass",
        "bcrypt",
        "sqlite3",
        "canvas",
        "cypress",
        "playwright",
        "husky",
        "core-js",
        "@sentry/cli",
        "prisma",
        "@prisma/client",
        "turbo",
        "@biomejs/biome",
        "node-gyp",
        "fsevents",
        "re2",
        "protobufjs",
        "grpc",
        "@grpc/grpc-js",
        "phantomjs-prebuilt",
        "chromedriver",
        "geckodriver",
        "electron-builder",
        "nodemon",
        "pm2",
        "forever",
        "keytar",
        "node-pty",
        "robotjs",
        "ffi-napi",
        "ref-napi",
        "uglify-js",
        "terser",
        "javascript-obfuscator",
        "webpack",
        "jquery",
        "three",
        "chart.js",
        "moment",
        "d3",
        "bootstrap",
        "lodash",
        "dotenv",
        "cross-env",
        "env-cmd",
        "aws-sdk",
        "@aws-sdk/credential-providers",
        "firebase-tools",
        "vercel",
        "netlify-cli",
        "wrangler",
        "@datadog/browser-rum",
        "posthog-js",
        "@segment/analytics-node",
        "mixpanel",
        "applicationinsights",
        "newrelic",
        "dd-trace",
        "@opentelemetry/sdk-node",
        "node-fetch",
        "axios",
        "ws",
        "socket.io",
        "ngrok",
        "localtunnel",
        "cloudflared",
        "@ngrok/ngrok",
        "node-machine-id",
        "systeminformation",
        "ssh2",
        "node-ssh",
        "simple-git",
        "execa",
        "shelljs",
        "cross-spawn",
        "puppeteer-extra",
        "selenium-webdriver",
        "web3",
        "ethers",
        "@solana/web3.js",
        "bip39",
        "tweetnacl",
        "crypto-js",
        "node-forge",
        "jsonwebtoken",
        "@mapbox/node-pre-gyp",
        "prebuild-install",
        "node-pre-gyp",
        "nan",
        "deasync",
        "better-sqlite3",
        "leveldown",
        "@tensorflow/tfjs-node",
        "onnxruntime-node",
        "@napi-rs/canvas",
        "lightningcss",
        "@parcel/watcher",
        "rollup",
        "vite",
        "@nx/nx-linux-x64-gnu",
        "@rollup/rollup-linux-x64-gnu",
        "@esbuild/linux-x64",
        "dprint",
        "lefthook",
    ],
    "pypi": [
        "pyarmor",
        "pyinstaller",
        "nuitka",
        "cryptography",
        "grpcio",
        "psycopg2-binary",
        "pywin32",
        "playwright",
        "selenium",
        "browser-cookie3",
        "keyring",
        "paramiko",
        "pycryptodome",
        "sentry-sdk",
        "posthog",
        "analytics-python",
        "datadog",
        "ddtrace",
        "newrelic",
        "opentelemetry-sdk",
        "requests",
        "httpx",
        "aiohttp",
        "websockets",
        "pyngrok",
        "pexpect",
        "psutil",
        "pynput",
        "pyautogui",
        "mss",
        "pyperclip",
        "keyboard",
        "web3",
        "eth-account",
        "solana",
        "bip-utils",
        "mnemonic",
        "pycryptodomex",
        "pyobfuscate",
        "python-minifier",
        "cython",
        "pybind11",
        "maturin",
        "setuptools-rust",
        "cffi",
        "pyzmq",
        "lxml",
        "pillow",
        "uvloop",
        "orjson",
        "pydantic-core",
        "tokenizers",
        "ruff",
        "uv",
        "black",
        "boto3",
        "awscli",
        "google-auth",
        "azure-identity",
        "python-dotenv",
        "environs",
        "docker",
        "fabric",
        "invoke",
        "sh",
        "plumbum",
        "pywebview",
        "pyqt5",
        "wxpython",
        "pygame",
        "chromedriver-autoinstaller",
        "webdriver-manager",
        "undetected-chromedriver",
        "selenium-wire",
        "mitmproxy",
        "scapy",
        "impacket",
        "pwntools",
        "yara-python",
        "pefile",
        "capstone",
        "unicorn",
        "frida",
        "pyarrow",
        "duckdb",
        "tensorflow-io-gcs-filesystem",
        "nvidia-ml-py",
    ],
}


def in_window(ts: str | None) -> bool:
    if not ts:
        return False
    t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return WINDOW[0] <= t <= WINDOW[1]


def safe(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("._")[:120]


async def npm_row(c: httpx.AsyncClient, name: str, source: str, rnd: random.Random) -> dict | None:
    doc = await get_json(c, npm.REGISTRY + quote(name, safe="@"))
    if not doc or "versions" not in doc:
        return None
    times = doc.get("time") or {}
    vs = [v for v in doc["versions"] if in_window(times.get(v)) and "-" not in v]
    if not vs:
        return None
    v = rnd.choice(vs)
    meta = npm.normalize(doc, v)
    if not meta["tarball_url"] or (meta["unpacked_size"] or 0) > MAX_BYTES * 4:
        return None
    if source == "top" and any(k in meta["scripts"] for k in ("preinstall", "install", "postinstall")):
        source = "hard"  # top packages with install hooks are exactly the hard negatives we want
    return {
        "ecosystem": "npm",
        "name": doc.get("name", name),
        "version": v,
        "date": times[v][:10],
        "url": meta["tarball_url"],
        "hash": meta["hash"],
        "registry_meta": meta,
        "source": source,
    }


async def pypi_row(c: httpx.AsyncClient, name: str, source: str, rnd: random.Random) -> dict | None:
    proj = await get_json(c, f"https://pypi.org/pypi/{quote(name)}/json")
    if not proj:
        return None
    rel = proj.get("releases") or {}
    cands = []
    for v, files in rel.items():
        sd = [f for f in files if f.get("packagetype") == "sdist" and not f.get("yanked")]
        if sd and in_window(sd[0].get("upload_time_iso_8601")) and sd[0].get("size", 0) <= MAX_BYTES:
            cands.append((v, sd[0]))
    if not cands:
        return None
    v, f = rnd.choice(cands)
    meta = pypi.normalize(proj, {"info": {**proj["info"], "version": v}, "urls": [f]})
    return {
        "ecosystem": "pypi",
        "name": proj["info"]["name"],
        "version": v,
        "date": f["upload_time_iso_8601"][:10],
        "url": f["url"],
        "hash": "sha256:" + f["digests"]["sha256"],
        "registry_meta": meta,
        "source": source,
    }


async def random_npm_names(c: httpx.AsyncClient, n: int, rnd: random.Random) -> list[str]:
    info = await get_json(c, "https://replicate.npmjs.com/registry/")
    top_seq = info["update_seq"]
    names: list[str] = []
    while len(names) < n * 3:
        since = rnd.randrange(top_seq // 3, top_seq)  # recent-ish history, where today's packages look like
        data = await get_json(c, npm.CHANGES, params={"since": since, "limit": 40})
        names += [r["id"] for r in (data or {}).get("results", []) if not r["id"].startswith("_")]
    return list(dict.fromkeys(names))


async def random_pypi_names(c: httpx.AsyncClient, n: int, rnd: random.Random) -> list[str]:
    r = await c.get(
        "https://pypi.org/simple/", headers={"Accept": "application/vnd.pypi.simple.v1+json"}, timeout=120
    )
    projects = [p["name"] for p in r.json()["projects"]]
    return rnd.sample(projects, n * 3)


def excluded_names() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {"npm": set(), "pypi": set()}
    with db.conn() as c:
        for r in c.execute("SELECT ecosystem, lower(name) AS n FROM osv_mal").fetchall():
            out[r["ecosystem"]].add(r["n"])
    for eco in ("npm", "pypi"):
        # manifests live only in the blobless clone's object store (no checkout on Windows)
        man = subprocess.run(
            ["git", "-C", str(ROOT / "datadog"), "show", f"HEAD:samples/{eco}/manifest.json"],  # noqa: S603, S607
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        out[eco] |= {k.lower() for k in json.loads(man)}
    for line in (ROOT / "datadog.jsonl").read_text().splitlines():
        r = json.loads(line)
        out[r["ecosystem"]].add(r["name"].lower())
    return out


async def main(n_top: int, n_random: int) -> None:
    rnd = random.Random(42)
    bad = excluded_names()
    print({k: len(v) for k, v in bad.items()}, flush=True)
    async with httpx.AsyncClient(headers=UA, timeout=60, follow_redirects=True) as c:
        jobs: list[tuple[str, str, str]] = []
        for eco in ("npm", "pypi"):
            top = Path(f"ml/data/top_{eco}.txt").read_text().split()
            jobs += [(eco, x, "top") for x in rnd.sample(top, n_top)]
            jobs += [(eco, x, "hard") for x in HARD[eco]]
        jobs += [("npm", x, "random") for x in await random_npm_names(c, n_random, rnd)][: n_random * 2]
        jobs += [("pypi", x, "random") for x in await random_pypi_names(c, n_random, rnd)][: n_random * 2]
        jobs = [j for j in dict.fromkeys(jobs) if j[1].lower() not in bad[j[0]]]
        print(f"{len(jobs)} candidate packages", flush=True)
        sem = asyncio.Semaphore(16)
        counts: dict[tuple[str, str], int] = {}
        targets = {"top": n_top, "random": n_random, "hard": 10_000}

        async def one(eco: str, name: str, source: str) -> dict | None:
            async with sem:
                if counts.get((eco, source), 0) >= targets[source]:
                    return None
                try:
                    row = await (npm_row if eco == "npm" else pypi_row)(c, name, source, rnd)
                except Exception as e:
                    print(f"skip {eco}:{name}: {e}", flush=True)
                    return None
                if row:
                    counts[(eco, row["source"])] = counts.get((eco, row["source"]), 0) + 1
                return row

        rows = [r for r in await asyncio.gather(*(one(*j) for j in jobs)) if r]
    with (ROOT / "benign.jsonl").open("w") as f:
        for r in rows:
            stem = f"{safe(r['name'])}-{safe(r['version'])}"
            f.write(
                json.dumps(
                    {
                        **r,
                        "label": 0,
                        "category": r["source"],
                        "url": r["url"],
                        "in": f"benign_pkgs/{r['ecosystem']}/{stem}.x",
                        "out": f"out/benign/{r['ecosystem']}/{stem}.json.z",
                    }
                )
                + "\n"
            )
    # fetch manifest for the sandbox (download destination == analysis input)
    (ROOT / "benign_fetch.jsonl").write_text(
        "\n".join(
            json.dumps(
                {
                    "url": r["url"],
                    "hash": r["hash"],
                    "out": f"benign_pkgs/{r['ecosystem']}/{safe(r['name'])}-{safe(r['version'])}.x",
                }
            )
            for r in rows
        )
    )
    print(f"wrote {len(rows)} rows", counts, flush=True)


if __name__ == "__main__":
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    asyncio.run(
        main(int(sys.argv[1]) if len(sys.argv) > 1 else 2000, int(sys.argv[2]) if len(sys.argv) > 2 else 1000)
    )
