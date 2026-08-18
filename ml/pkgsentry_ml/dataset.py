"""Corpus -> one deduplicated table with campaign ids.

Rows come from data/raw/{datadog,benign,ood}.jsonl manifests + sandbox results (zlib JSON).
Dedup: identical normalized-code fingerprints collapse to one row (conflicting labels -> dropped).
Campaigns: malicious rows sharing any *rare* code hash (seen in <= RARE rows, never in benign) are
unioned; this groups copy-paste malware families so a campaign never straddles train and test.
"""

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

from analyzer.neuter import load_result

from .features import vector

RAW = Path("data/raw")
SOURCES = ("datadog", "benign", "ood")
RARE = 50


class DSU:
    def __init__(self, n: int):
        self.p = list(range(n))

    def find(self, x: int) -> int:
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: int, b: int) -> None:
        self.p[self.find(a)] = self.find(b)


def load_rows(raw: Path = RAW, gd_dir: str = "out_gd") -> list[dict]:
    rows = []
    for src in SOURCES:
        man = raw / f"{src}.jsonl"
        if not man.exists():
            continue
        for line in man.read_text().splitlines():
            item = json.loads(line)
            p = raw / item["out"]
            if not p.exists():
                continue
            res = load_result(p.read_bytes())
            if "error" in res:
                continue
            gd = raw / item["out"].replace("out/", f"{gd_dir}/", 1)
            if gd.exists():
                g = load_result(gd.read_bytes())
                res["guarddog_issues"] = g.get("guarddog_issues")
                res["guarddog_rules"] = g.get("guarddog_rules")
            rows.append({"item": item, "res": res})
    return rows


def fingerprint(res: dict, item: dict) -> str:
    hs = res.get("file_hashes") or []
    basis = "|".join(hs) if hs else f"{item['ecosystem']}:{item['name']}:{item['version']}"
    return hashlib.sha1(basis.encode(), usedforsecurity=False).hexdigest()


def attack_types(f: dict, item: dict) -> list[str]:
    """Coarse attack-type tags for the per-type breakdown (rule-based, documented in BENCHMARKS)."""
    t = []
    if item.get("category") == "compromised_lib":
        t.append("compromised-lib")
    if f.get("has_install_hook") or f.get("setup_py_custom_cmd") or f.get("n_pth_files"):
        t.append("install-hook")
    if f.get("ts_lev", 4) <= 2 or f.get("ts_affix") or f.get("ts_sep_swap") or f.get("ts_scope_squat"):
        t.append("typosquat")
    if (
        f.get("n_credential_files")
        or f.get("n_ssh_keys")
        or f.get("n_browser_data")
        or f.get("n_crypto_wallets")
    ):
        t.append("credential-stealer")
    if f.get("n_download_exec"):
        t.append("downloader")
    if f.get("n_obfuscation") or f.get("n_long_b64") or f.get("frac_long_lines", 0) > 0.2:
        t.append("obfuscated")
    if f.get("version_inflated"):
        t.append("dependency-confusion")
    return t or ["other"]


def build(raw: Path = RAW) -> pd.DataFrame:
    loaded = load_rows(raw)
    recs = []
    for r in loaded:
        item, res = r["item"], r["res"]
        f = vector.build(item["ecosystem"], item["name"], res)
        recs.append(
            {
                "ecosystem": item["ecosystem"],
                "name": item["name"],
                "version": item["version"],
                "date": pd.Timestamp(item.get("date") or "2000-01-01"),
                "label": int(item["label"]),
                "source": item.get("source"),
                "category": item.get("category"),
                "is_ood": item.get("category") == "ood",
                "is_hard": item.get("source") == "hard",
                "fp": fingerprint(res, item),
                "hashes": res.get("file_hashes") or [],
                "code_text": res.get("code_text", ""),
                "guarddog_issues": res.get("guarddog_issues"),
                "attack_types": attack_types(f, item) if item["label"] else [],
                "in": item["in"],
                "ts_target": f.pop("_ts_target", None),
                **{f"f_{k}": v for k, v in f.items()},
            }
        )
    df = pd.DataFrame(recs)

    # dedup on fingerprint; same code with both labels = ambiguous (e.g. compromised lib vs clean), drop
    lab = df.groupby("fp")["label"].nunique()
    df = df[~df["fp"].isin(lab[lab > 1].index)]
    df = df.sort_values("date").drop_duplicates("fp", keep="first").reset_index(drop=True)

    # campaigns via rare shared code hashes among malicious rows
    benign_hashes = {h for hs in df.loc[df.label == 0, "hashes"] for h in hs}
    mal = df.index[df.label == 1].tolist()
    counts = Counter(h for i in mal for h in df.at[i, "hashes"])
    dsu = DSU(len(df))
    owner: dict[str, int] = {}
    for i in mal:
        for h in df.at[i, "hashes"]:
            if counts[h] <= RARE and h not in benign_hashes:
                if h in owner:
                    dsu.union(i, owner[h])
                else:
                    owner[h] = i
    # also same package name = same campaign (versions of one malicious package)
    by_name: dict[tuple, int] = {}
    for i in mal:
        k = (df.at[i, "ecosystem"], df.at[i, "name"].lower())
        if k in by_name:
            dsu.union(i, by_name[k])
        else:
            by_name[k] = i
    roots = [dsu.find(i) for i in range(len(df))]
    df["campaign"] = [
        f"m{r}" if df.at[i, "label"] == 1 else f"b:{df.at[i, 'ecosystem']}:{df.at[i, 'name'].lower()}"
        for i, r in enumerate(roots)
    ]
    return df.drop(columns=["hashes"])


def feature_columns(df: pd.DataFrame) -> list[str]:
    return sorted(c for c in df.columns if c.startswith("f_"))


def X(df: pd.DataFrame, cols: list[str]) -> np.ndarray:
    return df[cols].astype(float).to_numpy()


def campaign_sizes(df: pd.DataFrame) -> dict:
    s = df[df.label == 1].groupby("campaign").size()
    return {
        "n_campaigns": int(s.size),
        "largest": int(s.max()) if s.size else 0,
        "singletons": int((s == 1).sum()),
    }


def summary(df: pd.DataFrame) -> dict:
    d: dict = defaultdict(dict)
    for (eco, lab), n in df.groupby(["ecosystem", "label"]).size().items():
        d[eco]["malicious" if lab else "benign"] = int(n)
    return {
        "rows": len(df),
        "by_ecosystem": dict(d),
        "ood": int(df.is_ood.sum()),
        "hard_negatives": int(df.is_hard.sum()),
        **campaign_sizes(df),
    }
