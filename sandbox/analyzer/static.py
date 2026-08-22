"""Static features over an extracted package tree. Pure text/byte inspection; never executes code."""

import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path

CODE_EXT = {
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".jsx",
    ".py",
    ".pyw",
    ".sh",
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
    ".pth",
}
BINARY_EXT = {".exe", ".dll", ".so", ".dylib", ".node", ".bin", ".jar", ".scr", ".msi", ".elf", ".com"}
UNUSUAL_EXT = {".ps1", ".bat", ".cmd", ".vbs", ".scr", ".hta", ".lnk", ".pth", ".dat", ".enc", ".xyz"}
MAX_READ = 512 * 1024  # per file
MAX_SCAN = 8 * 1024 * 1024  # per package; bundled node_modules can be huge
INSTALL_HOOKS = ("preinstall", "install", "postinstall", "preuninstall", "postuninstall", "prepare")

# category -> regexes. Kept literal and boring on purpose: each hit can be shown to a reviewer.
PATTERNS: dict[str, list[str]] = {
    "network": [
        r"\brequire\(\s*['\"](?:node:)?(?:https?|net|dgram|dns|tls)['\"]\s*\)",
        r"\bfrom\s+['\"](?:node:)?(?:https?|net|dns)['\"]",
        r"\b(?:https?)\.(?:get|request)\s*\(",
        r"\bfetch\s*\(\s*['\"`]https?://",
        r"\baxios\b|\bnode-fetch\b|\bgot\(",
        r"\bXMLHttpRequest\b|\bWebSocket\s*\(",
        r"\burllib\.request\b|\burlopen\s*\(|\brequests\.(?:get|post|put)\s*\(|\bhttpx\.|\bhttp\.client\b",
        r"\bsocket\.socket\s*\(|\bsocket\.connect\b",
    ],
    "child_process": [
        r"\brequire\(\s*['\"](?:node:)?child_process['\"]\s*\)",
        r"\b(?:execSync|spawnSync|execFileSync|execFile|spawn)\s*\(",
        r"\bsubprocess\.(?:Popen|run|call|check_output|check_call)\b",
        r"\bos\.(?:system|popen|exec[lv]p?e?)\s*\(",
    ],
    "eval": [r"(?<![\w.])eval\s*\(", r"(?<![\w.])exec\s*\(", r"\bcompile\s*\([^)]*['\"]exec['\"]"],
    "function_ctor": [r"\bnew\s+Function\s*\(", r"(?<![\w.])Function\s*\(\s*['\"`]"],
    "dynamic_import": [
        r"(?<![\w.])import\s*\(",
        r"\b__import__\s*\(",
        r"\bimportlib\.import_module\b",
        r"\brequire\s*\(\s*[^'\"`\s)]",
    ],
    "base64": [
        r"\batob\s*\(",
        r"Buffer\.from\([^)]*['\"]base64['\"]",
        r"\bbase64\.(?:b64decode|b32decode|decodebytes)\b",
        r"\bb64decode\b",
    ],
    "hex_decode": [
        r"Buffer\.from\([^)]*['\"]hex['\"]",
        r"\bbytes\.fromhex\b",
        r"\bunhexlify\b",
        r"(?:\\x[0-9a-fA-F]{2}){16,}",
    ],
    "env_access": [r"\bprocess\.env\b(?!\.NODE_ENV)", r"\bos\.environ\b", r"\bos\.getenv\b"],
    "credential_files": [
        r"\.npmrc\b",
        r"\.pypirc\b",
        r"\.aws[/\\]credentials",
        r"\.docker[/\\]config\.json",
        r"\.git-credentials",
        r"\.kube[/\\]config",
        r"\bgcloud\b.*credentials",
        r"\.netrc\b",
        r"/etc/passwd",
        r"/etc/shadow",
    ],
    "ssh_keys": [r"\.ssh[/\\]", r"\bid_rsa\b", r"\bid_ed25519\b", r"\bauthorized_keys\b"],
    "browser_data": [
        r"Login Data",
        r"User Data[/\\]Default",
        r"\bCookies\b.*(?:Chrome|Edge|Brave)",
        r"Local State",
        r"(?:Mozilla|Firefox)[/\\].*[Pp]rofiles",
        r"\bkey4\.db\b",
        r"\blogins\.json\b",
    ],
    "crypto_wallets": [
        r"\bwallet\.dat\b",
        r"\bExodus\b",
        r"\bMetaMask\b|nkbihfbeogaeaoehlefnkodbefgpgknn",
        r"\belectrum\b",
        r"\bAtomic(?:\s|_)?Wallet\b",
        r"\bsolana[/\\]id\.json",
        r"\bkeystore\b",
        r"\bPhantom\b",
        r"\bseed phrase\b|\bmnemonic\b",
    ],
    "exfil_endpoints": [
        r"discord(?:app)?\.com/api/webhooks",
        r"api\.telegram\.org/bot",
        r"\bngrok\b",
        r"pipedream\.net|webhook\.site|requestbin|interact\.sh|oast\.",
        r"\b(?!(?:127|10|0)\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b",  # public raw IP:port
    ],
    "persistence": [
        r"\bcrontab\b",
        r"\.bashrc\b|\.zshrc\b|\.profile\b",
        r"CurrentVersion\\\\Run",
        r"\bschtasks\b",
        r"LaunchAgents",
    ],
    "download_exec": [
        r"\bcurl\s+[^|]*\|\s*(?:ba)?sh",
        r"\bwget\s+[^|;]*(?:\||&&)\s*(?:ba)?sh",
        r"\bchmod\s+\+x\b",
        r"Invoke-WebRequest|DownloadString|iwr\s",
    ],
    "obfuscation": [
        r"_0x[0-9a-f]{4,6}",
        r"\bString\.fromCharCode\s*\(",
        r"\\u00[0-9a-f]{2}(?:\\u00[0-9a-f]{2}){8,}",
        r"\bmarshal\.loads\b|\bzlib\.decompress\b",
    ],
}
_COMPILED = {
    k: [re.compile(p, re.I if k in ("browser_data", "crypto_wallets") else 0) for p in v]
    for k, v in PATTERNS.items()
}
B64_RUN = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")
WS = re.compile(r"\s+")
HEX_RUN = re.compile(r"\b[0-9a-fA-F]{200,}\b")
SETUP_CMDCLASS = re.compile(
    r"cmdclass\s*=|class\s+\w+\s*\(\s*(?:install|develop|egg_info|build_py|sdist)\s*\)"
)
NODE_ENTRY = re.compile(r"\bnode\s+([\w./-]+\.(?:c|m)?js)\b|\bnode\s+([\w./-]+)")


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _is_binary(head: bytes) -> bool:
    return (
        head[:4] in (b"\x7fELF", b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe")
        or head[:2] == b"MZ"
    )


def _package_root(files: list[Path], root: Path) -> Path:
    """Find the directory holding package.json / setup.py / pyproject.toml (shallowest)."""
    marks = [
        f for f in files if f.name in ("package.json", "setup.py", "pyproject.toml", "PKG-INFO", "setup.cfg")
    ]
    marks.sort(key=lambda p: len(p.parts))
    return marks[0].parent if marks else root


PKG_INFO_FIELD = re.compile(r"^([A-Za-z-]+): (.*)$", re.M)


def _first(fields: dict[str, list[str]], key: str) -> str | None:
    vals = fields.get(key)
    return vals[0] if vals else None


def read_manifest(files: list[Path], pkg_root: Path) -> dict:
    """Name/version/description/repo/license/deps from the package's own manifest (package.json or PKG-INFO)."""
    m: dict = {}
    pj = pkg_root / "package.json"
    if pj in files:
        try:
            d = json.loads(pj.read_text("utf-8-sig", "replace"))
            repo = d.get("repository")
            deps = d.get("dependencies")
            m = {
                "name": d.get("name"),
                "version": d.get("version"),
                "description": d.get("description"),
                "repository": repo.get("url") if isinstance(repo, dict) else repo,
                "homepage": d.get("homepage"),
                "license": d.get("license") if isinstance(d.get("license"), str) else None,
                "author": d["author"].get("name") if isinstance(d.get("author"), dict) else d.get("author"),
                "n_dependencies": len(deps) if isinstance(deps, dict) else 0,
            }
        except (json.JSONDecodeError, AttributeError):
            pass
    else:
        info = next(
            (f for f in sorted(files, key=lambda p: len(p.parts)) if f.name in ("PKG-INFO", "METADATA")), None
        )
        if info is not None:
            head = info.read_text("utf-8", "replace").split("\n\n", 1)[0]
            fields: dict[str, list[str]] = {}
            for k, v in PKG_INFO_FIELD.findall(head):
                fields.setdefault(k.lower(), []).append(v.strip())
            urls = fields.get("project-url", []) + fields.get("home-page", [])
            m = {
                "name": _first(fields, "name"),
                "version": _first(fields, "version"),
                "description": _first(fields, "summary"),
                "repository": next(
                    (u.split(",", 1)[-1].strip() for u in urls if "github.com" in u or "gitlab.com" in u),
                    None,
                ),
                "homepage": _first(fields, "home-page"),
                "license": _first(fields, "license"),
                "author": _first(fields, "author") or _first(fields, "author-email"),
                "n_dependencies": len(fields.get("requires-dist", [])),
            }
    m["has_readme"] = any(f.name.lower().startswith("readme") for f in files)
    return {k: (v[:300] if isinstance(v, str) else v) for k, v in m.items()}


def analyze_tree(files: list[Path], root: Path) -> dict:
    pkg_root = _package_root(files, root)
    feats: dict[str, float] = {f"n_{k}": 0 for k in PATTERNS}
    feats.update({f"install_{k}": 0 for k in PATTERNS})
    feats["scan_truncated"] = 0
    snippets: list[dict] = []
    ext_counts: Counter[str] = Counter()
    entropies: list[float] = []
    total_bytes = 0
    n_binary = n_unusual = n_code = long_b64 = long_hex = 0
    long_lines = total_lines = 0
    max_line = 0
    code_bytes = 0

    install_files: set[Path] = set()
    hooks: dict[str, str] = {}
    pkg_json = pkg_root / "package.json"
    if pkg_json in files:
        try:
            pj = json.loads(pkg_json.read_text("utf-8-sig", "replace"))  # npm strips a BOM; so must we
            scripts = pj.get("scripts") or {}
            if isinstance(scripts, dict):
                hooks = {k: str(v) for k, v in scripts.items() if k in INSTALL_HOOKS}
            for cmd in hooks.values():
                for m in NODE_ENTRY.finditer(cmd):
                    target = (pkg_root / (m.group(1) or m.group(2))).resolve()
                    for cand in (target, target.with_suffix(".js"), target / "index.js"):
                        if cand in files:
                            install_files.add(cand)
            main = pj.get("main")
            entry = pkg_root / (main if isinstance(main, str) else "index.js")
        except (json.JSONDecodeError, OSError):
            entry = pkg_root / "index.js"
    else:
        entry = pkg_root / "__init__.py"

    setup_py = pkg_root / "setup.py"
    setup_custom = 0
    if setup_py in files:
        install_files.add(setup_py)
        src = setup_py.read_text("utf-8", "replace")
        setup_custom = int(bool(SETUP_CMDCLASS.search(src)))
    pth_files = [f for f in files if f.suffix == ".pth"]
    install_files.update(pth_files)  # .pth runs on interpreter start: treat as install-time

    encoder_parts: list[str] = []
    file_hashes: list[str] = []  # whitespace-normalized code hashes, for dedup + campaign grouping
    fallback: list[tuple[int, str]] = []  # (hits, text) when no install/entry file is found
    for f in files:
        try:
            size = f.stat().st_size
        except OSError:
            continue
        total_bytes += size
        ext = f.suffix.lower()
        ext_counts[ext] += 1
        with f.open("rb") as fh:
            raw = fh.read(MAX_READ)
        if _is_binary(raw) or ext in BINARY_EXT:
            n_binary += 1
        if ext in UNUSUAL_EXT:
            n_unusual += 1
        if ext not in CODE_EXT and f.name not in ("package.json", "setup.py", "setup.cfg"):
            continue
        if code_bytes > MAX_SCAN and f not in install_files:
            feats["scan_truncated"] = 1
            continue
        n_code += 1
        code_bytes += len(raw)
        entropies.append(shannon_entropy(raw))
        text = raw.decode("utf-8", "replace")
        norm = WS.sub("", text)
        if len(norm) > 64:  # skip trivial stubs, they collide across unrelated packages
            file_hashes.append(hashlib.sha1(norm.encode(), usedforsecurity=False).hexdigest()[:16])
        long_b64 += len(B64_RUN.findall(text))
        long_hex += len(HEX_RUN.findall(text))
        lines = text.splitlines()
        total_lines += len(lines)
        for ln in lines:
            L = len(ln)
            max_line = max(max_line, L)
            if L > 500:
                long_lines += 1
        is_install = f in install_files
        file_hits = 0
        rel = str(f.relative_to(pkg_root)) if pkg_root in f.parents else f.name
        for cat, regs in _COMPILED.items():
            hits = 0
            for rx in regs:
                for m in rx.finditer(text):
                    hits += 1
                    if len(snippets) < 40:
                        line_no = text.count("\n", 0, m.start()) + 1
                        line = lines[line_no - 1] if line_no - 1 < len(lines) else ""
                        snippets.append(
                            {
                                "file": rel,
                                "line": line_no,
                                "category": cat,
                                "install": is_install,
                                "text": line[:300],
                            }
                        )
            feats[f"n_{cat}"] += hits
            file_hits += hits
            if is_install:
                feats[f"install_{cat}"] += hits
        if is_install or f == entry:
            encoder_parts.append(f"// FILE: {rel}{' [install]' if is_install else ''}\n{text[:6000]}")
        else:
            fallback.append((file_hits, f"// FILE: {rel}\n{text[:6000]}"))

    if not encoder_parts:
        encoder_parts = [t for _, t in sorted(fallback, key=lambda x: -x[0])[:3]]
    if hooks:
        encoder_parts.insert(0, "// package.json scripts\n" + json.dumps(hooks))
    n_files = len(files)
    feats.update(
        {
            "has_install_hook": int(bool(hooks)),
            "n_install_hooks": len(hooks),
            "install_hook_runs_node": int(any("node" in v for v in hooks.values())),
            "install_hook_shell": int(
                any(re.search(r"curl|wget|sh\s|bash|powershell|\|\|", v) for v in hooks.values())
            ),
            "setup_py_present": int(setup_py in files),
            "setup_py_custom_cmd": setup_custom,
            "n_pth_files": len(pth_files),
            "n_files": n_files,
            "n_code_files": n_code,
            "n_binary_files": n_binary,
            "n_unusual_ext": n_unusual,
            "n_distinct_ext": len(ext_counts),
            "total_bytes": total_bytes,
            "code_bytes": code_bytes,
            "entropy_max": max(entropies, default=0.0),
            "entropy_mean": sum(entropies) / len(entropies) if entropies else 0.0,
            "n_long_b64": long_b64,
            "n_long_hex": long_hex,
            "max_line_len": max_line,
            "frac_long_lines": long_lines / total_lines if total_lines else 0.0,
            "avg_line_len": code_bytes / total_lines if total_lines else 0.0,
        }
    )
    # prioritise install-time and high-signal snippets for the UI
    order = [
        "exfil_endpoints",
        "download_exec",
        "credential_files",
        "ssh_keys",
        "browser_data",
        "crypto_wallets",
        "child_process",
        "eval",
    ]
    snippets.sort(
        key=lambda s: (not s["install"], order.index(s["category"]) if s["category"] in order else 99)
    )
    return {
        "features": feats,
        "manifest": read_manifest(files, pkg_root),
        "snippets": snippets[:20],
        "file_hashes": sorted(set(file_hashes))[:500],
        "code_text": "\n\n".join(encoder_parts)[:20000],
    }
