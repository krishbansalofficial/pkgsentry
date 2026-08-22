"""Robustness transforms over an extracted tree (sandbox only). Tools parse code; nothing is executed.

obfuscate        JS -> javascript-obfuscator, Python -> python-minifier (rename + minify)
hook_to_runtime  move install-time payloads into runtime code:
                 npm: drop install hooks from package.json, require() the hook file from the main entry
                 PyPI: move setup.py's code into the package __init__ and leave a plain setup.py
"""

import json
import re
import subprocess
from pathlib import Path

HOOKS = ("preinstall", "install", "postinstall")
NODE_FILE = re.compile(r"\bnode\s+([\w./-]+)")


def _writable(p: Path) -> None:
    p.chmod(0o644)


def obfuscate(files: list[Path]) -> int:
    n = 0
    for f in files:
        try:
            if f.suffix in (".js", ".cjs", ".mjs") and f.stat().st_size < 400_000:
                _writable(f)
                p = subprocess.run(  # noqa: S603  # fixed argv; the obfuscator parses, never runs, the input
                    [
                        "javascript-obfuscator",
                        str(f),
                        "--output",
                        str(f),
                        "--compact",
                        "true",
                        "--string-array",
                        "true",  # noqa: S607
                        "--string-array-encoding",
                        "base64",
                        "--identifier-names-generator",
                        "hexadecimal",
                    ],
                    capture_output=True,
                    timeout=60,
                )
                n += p.returncode == 0
            elif f.suffix == ".py" and f.stat().st_size < 400_000:
                import python_minifier

                _writable(f)
                src = f.read_text("utf-8", "replace")
                f.write_text(
                    python_minifier.minify(src, rename_locals=True, rename_globals=False, hoist_literals=True)
                )
                n += 1
        except Exception:  # noqa: S112  # unparsable sample: keep original
            continue
    return n


def hook_to_runtime(files: list[Path], pkg_root: Path) -> int:
    pj = pkg_root / "package.json"
    if pj in files:
        d = json.loads(pj.read_text("utf-8-sig", "replace"))
        scripts = d.get("scripts") or {}
        targets = []
        for h in HOOKS:
            cmd = scripts.pop(h, None)
            if cmd:
                targets += NODE_FILE.findall(cmd)
        if not targets:
            return 0
        main = pkg_root / (d.get("main") or "index.js")
        main.parent.mkdir(parents=True, exist_ok=True)
        prelude = "".join(f"require('./{Path(t).as_posix().lstrip('./')}');\n" for t in targets)
        old = main.read_text("utf-8", "replace") if main.exists() else ""
        if main.exists():
            _writable(main)
        main.write_text(prelude + old)
        if main not in files:
            files.append(main)
        d["scripts"] = scripts
        _writable(pj)
        pj.write_text(json.dumps(d))
        return 1
    setup = pkg_root / "setup.py"
    if setup in files:
        code = setup.read_text("utf-8", "replace")
        pkgs = [f for f in files if f.name == "__init__.py"]
        init = min(pkgs, key=lambda p: len(p.parts)) if pkgs else pkg_root / "payload" / "__init__.py"
        init.parent.mkdir(parents=True, exist_ok=True)
        if init.exists():
            _writable(init)
        init.write_text(code + "\n" + (init.read_text("utf-8", "replace") if init.exists() else ""))
        if init not in files:
            files.append(init)
        _writable(setup)
        setup.write_text("from setuptools import setup\nsetup()\n")
        return 1
    return 0
