"""Typosquat features against the top-10k packages per ecosystem."""

import re
from functools import lru_cache
from pathlib import Path

from rapidfuzz import process
from rapidfuzz.distance import Levenshtein

DATA = Path(__file__).resolve().parents[2] / "data"
ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm"]
_POS = {c: (r, i) for r, row in enumerate(ROWS) for i, c in enumerate(row)} | {
    str(d): (-1, (d - 1) % 10) for d in range(10)
}
AFFIXES = (
    "js",
    "py",
    "node",
    "python",
    "dev",
    "lib",
    "utils",
    "util",
    "cli",
    "api",
    "sdk",
    "core",
    "pkg",
    "tool",
    "tools",
    "plugin",
    "helper",
    "helpers",
    "client",
    "beta",
    "next",
    "pro",
    "official",
    "secure",
    "fix",
    "patch",
    "2",
    "3",
    "x",
)
SEP = re.compile(r"[-_.]+")


def normalize(name: str, ecosystem: str) -> str:
    n = name.lower()
    return SEP.sub("-", n) if ecosystem == "pypi" else n  # PEP 503


@lru_cache
def top(ecosystem: str) -> tuple[list[str], dict[str, int]]:
    path = DATA / f"top_{ecosystem}.txt"
    names = [normalize(x, ecosystem) for x in path.read_text().split()] if path.exists() else []
    return names, {n: i for i, n in enumerate(names)}


def _key_cost(a: str, b: str) -> float:
    pa, pb = _POS.get(a), _POS.get(b)
    if pa and pb and abs(pa[0] - pb[0]) <= 1 and abs(pa[1] - pb[1]) <= 1:
        return 0.5  # adjacent keys: a likely fat-finger
    return 1.0


def keyboard_distance(s: str, t: str) -> float:
    """Edit distance where substituting an adjacent key costs 0.5 (and transpositions cost 1)."""
    m, n = len(s), len(t)
    d = [[0.0] * (n + 1) for _ in range(m + 1)]
    for i in range(m + 1):
        d[i][0] = float(i)
    for j in range(n + 1):
        d[0][j] = float(j)
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            sub = 0.0 if s[i - 1] == t[j - 1] else _key_cost(s[i - 1], t[j - 1])
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + sub)
            if i > 1 and j > 1 and s[i - 1] == t[j - 2] and s[i - 2] == t[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[m][n]


def _strip_affix(n: str) -> list[str]:
    out = []
    parts = SEP.split(n)
    if len(parts) > 1:
        if parts[-1] in AFFIXES:
            out.append("-".join(parts[:-1]))
        if parts[0] in AFFIXES:
            out.append("-".join(parts[1:]))
    for a in AFFIXES:
        if len(n) > len(a) + 2:
            if n.endswith(a):
                out.append(n[: -len(a)].rstrip("-_."))
            if n.startswith(a):
                out.append(n[len(a) :].lstrip("-_."))
    return out


def features(name: str, ecosystem: str) -> dict:
    """Distances to the nearest *other* popular package (self excluded, so popularity itself is not a feature)."""
    names, rank = top(ecosystem)
    n = normalize(name, ecosystem)
    scoped = n.startswith("@") and "/" in n
    bare = n.split("/", 1)[1] if scoped else n
    out: dict = {
        "name_len": len(bare),
        "name_is_scoped": int(scoped),
        "name_digits": sum(c.isdigit() for c in bare),
        "name_seps": len(SEP.findall(bare)),
    }
    if not names:
        return out | {
            "ts_lev": float("nan"),
            "ts_kbd": float("nan"),
            "ts_affix": 0,
            "ts_sep_swap": 0,
            "ts_scope_squat": 0,
            "ts_target_rank": float("nan"),
        }
    cands = [
        x
        for x in process.extract(bare, names, scorer=Levenshtein.distance, limit=6, score_cutoff=3)
        if x[0] != n and x[0] != bare
    ]
    lev, target = (cands[0][1], cands[0][0]) if cands else (99, None)
    kbd = min((keyboard_distance(bare, c[0]) for c in cands), default=99.0)
    affix_target = next((s for s in _strip_affix(bare) if s in rank and s != n), None)
    squashed = bare.replace("-", "").replace("_", "").replace(".", "")
    sep_swap = (
        next(
            (
                x
                for x in names
                if x not in (n, bare) and x.replace("-", "").replace("_", "").replace(".", "") == squashed
            ),
            None,
        )
        if len(squashed) > 3
        else None
    )
    out.update(
        {
            "ts_lev": float(min(lev, 4)),
            "ts_kbd": float(min(kbd, 4)),
            "ts_affix": int(affix_target is not None),
            "ts_sep_swap": int(sep_swap is not None),
            # "@evil/lodash": popular bare name under an unrelated scope
            "ts_scope_squat": int(scoped and bare in rank and n not in rank),
            "ts_target_rank": float(rank.get(target or affix_target or sep_swap or "", 10_000)),
        }
    )
    out["_ts_target"] = target or affix_target or sep_swap  # for reasons, not a model feature
    return out
