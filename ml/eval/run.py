"""Reproducible evaluation: `make eval` (python -m ml.eval.run).

Trains every model per split (no random splits), scores every baseline, writes docs/BENCHMARKS.md,
plots under docs/img/, results JSON under ml/eval/results/, and logs runs to MLflow (./mlruns).
Encoder checkpoints are cached per split (data/models/enc_<split>), so re-runs only redo what changed.
Flags: --no-encoder (LightGBM-only, CPU), --skip-robustness, --final (also train + export the production bundle).
"""

import argparse
import json
import math
import re
import time
from datetime import UTC, datetime
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.metrics import precision_recall_curve  # noqa: E402

from pkgsentry_ml import baselines, dataset, metrics, splits, train  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "ml/eval/results"
IMG = ROOT / "docs/img"
CACHE = ROOT / "data/processed"
MODELS = ROOT / "data/models"
RAW = ROOT / "data/raw"


def volumes() -> dict:
    """Daily volumes for the 50 alerts/day budget, measured from the live DB (cached for offline re-runs)."""
    cache = ROOT / "ml/data/volume.json"
    try:
        from pkgsentry_core import db

        with db.conn() as c:
            rel = c.execute(
                """SELECT count(*) AS n, extract(epoch FROM max(discovered_at) - min(discovered_at)) / 86400 AS days
                   FROM releases WHERE discovered_at > (SELECT min(discovered_at) + interval '10 minutes' FROM releases)"""
            ).fetchone()
            mal = c.execute(
                "SELECT count(*) / 90.0 AS per_day FROM osv_mal WHERE published_at > now() - interval '90 days'"
            ).fetchone()
        if rel["days"] and rel["days"] > 0.008:
            v = {
                "benign_per_day": float(rel["n"] / rel["days"]),
                "malicious_per_day": float(mal["per_day"]),
                "measured_at": datetime.now(UTC).isoformat(),
                "window_days": float(rel["days"]),
            }
            cache.write_text(json.dumps(v, indent=2))
            return v
    except Exception as e:  # offline: use the last measured values
        print(f"volumes: DB unavailable ({e}); using cache")
    return json.loads(cache.read_text())


def load_df(rebuild: bool) -> pd.DataFrame:
    CACHE.mkdir(parents=True, exist_ok=True)
    p = CACHE / "dataset.parquet"
    if p.exists() and not rebuild:
        return pd.read_parquet(p)
    df = dataset.build(RAW)
    df.to_parquet(p)
    return df


def encoder_scores(split: splits.Split, use: bool) -> tuple[np.ndarray | None, np.ndarray | None]:
    if not use:
        return None, None
    from pkgsentry_ml import encoder

    d = MODELS / f"enc_{split.name.replace(':', '_').replace('->', '_')}"
    tag = "time" if split.name == "ood" else None  # ood shares the time split's training data
    if tag:
        d = MODELS / "enc_time"
    cache = CACHE / f"encpred_{split.name.replace(':', '_').replace('->', '_')}.npz"
    if cache.exists():
        z = np.load(cache)
        if len(z["calib"]) == len(split.calib) and len(z["test"]) == len(split.test):
            print(f"[{split.name}] encoder predictions from cache", flush=True)
            return z["calib"], z["test"]
    t0 = time.time()
    final = encoder.train(
        split.train.code_text.tolist(),
        split.train.label.tolist(),
        d,
        log=lambda m: print(f"[{split.name}] {m}", flush=True),
    )
    print(f"[{split.name}] encoder ready in {time.time() - t0:.0f}s", flush=True)
    p_cal = encoder.predict(final, split.calib.code_text.tolist())
    p_test = encoder.predict(final, split.test.code_text.tolist())
    np.savez(cache, calib=p_cal, test=p_test)  # resumable: a killed run skips finished splits
    return p_cal, p_test


def run_split(split: splits.Split, cols: list[str], vol: dict, use_encoder: bool) -> tuple[dict, dict]:
    te = split.test
    y, hard = te.label.to_numpy(), te.is_hard.to_numpy()
    M, B = vol["malicious_per_day"], vol["benign_per_day"]
    feats = [{c[2:]: r[c] for c in cols} for r in te[cols].to_dict("records")]
    scores: dict[str, np.ndarray] = {}
    if te.guarddog_issues.notna().mean() > 0.95:
        scores["A GuardDog rules"] = te.guarddog_issues.fillna(0).to_numpy(dtype=float)
    for name, fn in baselines.BASELINES.items():
        scores[name] = np.array([fn(f) for f in feats])
    booster = train.train_lgbm(split.train, split.calib, cols)
    p_lgb_cal, p_lgb = booster.predict(dataset.X(split.calib, cols)), booster.predict(dataset.X(te, cols))
    scores["M1 LightGBM"] = p_lgb
    p_enc_cal, p_enc = encoder_scores(split, use_encoder)
    members_cal, members = [p_lgb_cal], [p_lgb]
    if p_enc is not None:
        scores["M2 UniXcoder encoder"] = p_enc
        members_cal.append(p_enc_cal)
        members.append(p_enc)
    st = train.fit_stacker(members_cal, split.calib.label.to_numpy(), use_encoder=p_enc is not None)
    scores["Ensemble (stacked + isotonic)"] = train.apply_stacker(st, members)
    rows = {}
    for name, s in scores.items():
        rows[name] = metrics.evaluate(
            y, s, hard, M, B, probabilistic=name.startswith(("M1", "M2", "Ensemble"))
        )
    # per attack type: recall at the ensemble's budget threshold
    ens, thr = scores["Ensemble (stacked + isotonic)"], rows["Ensemble (stacked + isotonic)"]["threshold"]
    types: dict[str, list[int]] = {}
    for at, s in zip(te.attack_types, ens, strict=True):
        for t in at if len(at) else []:
            types.setdefault(t, []).append(int(s >= thr))
    extra = {
        "booster": booster,
        "stacker": st,
        "scores": scores,
        "per_type": {t: (float(np.mean(v)), len(v)) for t, v in types.items()},
        "reliability": metrics.reliability(y, ens),
        "n_train": len(split.train),
        "n_calib": len(split.calib),
    }
    return rows, extra


def robustness(split: splits.Split, cols: list[str], extra: dict, vol: dict, n: int = 300) -> dict:
    """Re-score known malware after obfuscation and after moving payloads out of install hooks (sandboxed)."""
    from analyzer.neuter import load_result
    from pkgsentry_ml.features import vector
    from pkgsentry_worker.sandbox import batch

    mal = split.test[split.test.label == 1]
    mal = mal.sample(min(n, len(mal)), random_state=0)
    manifest = []
    for _, r in mal.iterrows():
        for mode in ("obfuscate", "hook_to_runtime"):
            manifest.append(
                {
                    "in": r["in"],
                    "out": f"out_robust/{mode}/{Path(r['in']).stem}.json.z",
                    "transform": mode,
                    "ecosystem": r.ecosystem,
                }
            )
    (RAW / "robust.jsonl").write_text("\n".join(json.dumps(m) for m in manifest))
    batch(RAW, "robust.jsonl", cpus="4", timeout=4 * 3600)
    thr = extra["rows"]["Ensemble (stacked + isotonic)"]["threshold"] if "rows" in extra else 0.5
    out = {}
    for mode in ("obfuscate", "hook_to_runtime"):
        rows_x, texts, base_s = [], [], []
        for _, r in mal.iterrows():
            p = RAW / f"out_robust/{mode}/{Path(r['in']).stem}.json.z"
            if not p.exists():
                continue
            res = load_result(p.read_bytes())
            if "error" in res:
                continue  # transform not applicable (e.g. no install hook to move)
            f = vector.build(r.ecosystem, r["name"], res)
            rows_x.append([math.nan if (v := f.get(c[2:])) is None else float(v) for c in cols])
            texts.append(res.get("code_text", ""))
            base_s.append(
                float(extra["scores"]["Ensemble (stacked + isotonic)"][split.test.index.get_loc(r.name)])
            )
        if not base_s:
            continue
        members = [extra["booster"].predict(np.array(rows_x))]
        if extra["stacker"]["use_encoder"]:
            from pkgsentry_ml import encoder

            members.append(encoder.predict(MODELS / "enc_time/final", texts))  # one model load, batched
        b, s_new = np.array(base_s), train.apply_stacker(extra["stacker"], members)
        out[mode] = {
            "n": len(b),
            "recall_before": float((b >= thr).mean()),
            "recall_after": float((s_new >= thr).mean()),
            "mean_score_before": float(b.mean()),
            "mean_score_after": float(s_new.mean()),
        }
    return out


def drift(split: splits.Split, extra: dict) -> list[dict]:
    ens = pd.Series(extra["scores"]["Ensemble (stacked + isotonic)"], index=split.test.index)
    lgb_ = pd.Series(extra["scores"]["M1 LightGBM"], index=split.test.index)
    out = []
    for month, g in splits.monthly(split.test):
        out.append(
            {
                "month": month,
                "n": len(g),
                "pos": int(g.label.sum()),
                "ensemble_pr_auc": metrics.safe_auc(metrics.average_precision_score, g.label, ens[g.index]),
                "lgbm_pr_auc": metrics.safe_auc(metrics.average_precision_score, g.label, lgb_[g.index]),
            }
        )
    return out


def fmt(v, pct=False) -> str:
    if v is None or (isinstance(v, float) and math.isnan(v)):
        return "n/a"
    return f"{v * 100:.1f}%" if pct else f"{v:.3f}"


def plots(split_res: dict, time_split: splits.Split, drift_rows: list[dict], rob: dict) -> None:
    IMG.mkdir(parents=True, exist_ok=True)
    ex = split_res["time"]["extra"]
    y = time_split.test.label.to_numpy()
    plt.figure(figsize=(6, 5))
    for name, s in ex["scores"].items():
        p, r, _ = precision_recall_curve(y, s)
        plt.plot(r, p, label=name, lw=2 if name.startswith("Ensemble") else 1)
    (
        plt.xlabel("recall"),
        plt.ylabel("precision"),
        plt.title("PR curves (time split)"),
        plt.legend(fontsize=7),
        plt.grid(alpha=0.3),
    )
    plt.tight_layout(), plt.savefig(IMG / "pr_time.png", dpi=130), plt.close()
    rel = ex["reliability"]
    plt.figure(figsize=(5, 5))
    plt.plot([0, 1], [0, 1], "k--", lw=1)
    plt.plot([a for a, _, _ in rel], [b for _, b, _ in rel], "o-", label="ensemble")
    (
        plt.xlabel("predicted probability"),
        plt.ylabel("observed malicious rate"),
        plt.title("Reliability (time split)"),
        plt.legend(),
    )
    plt.tight_layout(), plt.savefig(IMG / "reliability_time.png", dpi=130), plt.close()
    if drift_rows:
        plt.figure(figsize=(7, 4))
        plt.plot(
            [d["month"] for d in drift_rows],
            [d["ensemble_pr_auc"] for d in drift_rows],
            "o-",
            label="ensemble",
        )
        plt.plot(
            [d["month"] for d in drift_rows], [d["lgbm_pr_auc"] for d in drift_rows], "s--", label="LightGBM"
        )
        (
            plt.xticks(rotation=45, fontsize=7),
            plt.ylabel("PR AUC"),
            plt.title("Drift: monthly PR AUC after the cutoff"),
            plt.legend(),
            plt.grid(alpha=0.3),
        )
        plt.tight_layout(), plt.savefig(IMG / "drift.png", dpi=130), plt.close()
    if rob:
        plt.figure(figsize=(5, 4))
        modes = list(rob)
        plt.bar([m + "\nbefore" for m in modes], [rob[m]["recall_before"] for m in modes], color="#4c78a8")
        plt.bar([m + "\nafter" for m in modes], [rob[m]["recall_after"] for m in modes], color="#e45756")
        (
            plt.ylabel("recall @ 50 alerts/day"),
            plt.title("Robustness"),
            plt.tight_layout(),
            plt.savefig(IMG / "robustness.png", dpi=130),
            plt.close(),
        )


def write_markdown(
    summary: dict, split_res: dict, vol: dict, rob: dict, drift_rows: list[dict], onnx: dict | None
) -> str:
    L = [
        "# Benchmarks",
        "",
        "_Generated by `make eval`. Every number below comes from that run._",
        "",
    ]
    L += [
        "## Data",
        "",
        f"- {summary['rows']} deduplicated package versions; by ecosystem: `{json.dumps(summary['by_ecosystem'])}`",
        f"- {summary['n_campaigns']} malware campaigns after grouping by shared rare code hashes (largest {summary['largest']}, {summary['singletons']} singletons)",
        f"- {summary['hard_negatives']} hard negatives (native builds, binary-downloading installers, telemetry, minified bundles, credential tooling)",
        f"- {summary['ood']} out-of-distribution malware (OSV MAL records not in the Datadog set, still downloadable)",
        "",
        "## Budget",
        "",
        f"Precision/recall are reported at a fixed budget of **50 alerts/day**, using live volumes measured by the poller "
        f"({vol['benign_per_day']:,.0f} releases/day) and OSV MAL publications over the last 90 days ({vol['malicious_per_day']:.1f}/day). "
        "Precision therefore reflects the real class prior, not the ~50% malware share of the test sets. "
        "Because a test set with n benign packages cannot resolve FPR below ~1/n, the lower bound replaces an observed FPR of 0 "
        "with the rule-of-three 95% upper bound 3/n. Binary heuristics (B1/B2) alert on every match and cannot meet the budget, "
        "so their budget metrics are n/a.",
        "",
    ]
    order = ["time", "campaign", "cross:npm->pypi", "cross:pypi->npm", "ood"]
    for sname in order:
        if sname not in split_res:
            continue
        sr = split_res[sname]
        L += [
            f"## Split: `{sname}`",
            "",
            f"{sr['note']}. train={sr['extra']['n_train']}, calib={sr['extra']['n_calib']}, "
            f"test={next(iter(sr['rows'].values()))['n_test']} ({next(iter(sr['rows'].values()))['n_pos']} malicious)",
            "",
            "| Model | PR AUC | ROC AUC | Precision @50/day | (95% lower bound) | Recall @50/day | FPR hard neg | Brier |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for name, m in sr["rows"].items():
            L.append(
                f"| {name} | **{fmt(m['pr_auc'])}** | {fmt(m['roc_auc'])} | {fmt(m['precision@50/day'], True)} | {fmt(m['precision@50/day_lb'], True)} | {fmt(m['recall@50/day'], True)} | {fmt(m['fpr_hard_neg'], True)} | {fmt(m['brier'])} |"
            )
        L.append("")
    ex = split_res["time"]["extra"]
    L += [
        "## Per attack type (time split, ensemble recall @50/day)",
        "",
        "| Attack type | Recall | n |",
        "|---|---|---|",
    ]
    for t, (r, n) in sorted(ex["per_type"].items(), key=lambda x: -x[1][1]):
        L.append(f"| {t} | {fmt(r, True)} | {n} |")
    L += [
        "",
        "Types are rule-based tags from static features (a sample can have several).",
        "",
        "## Robustness (time split models)",
        "",
        "| Transform | n | Recall before | Recall after | Mean score before | after |",
        "|---|---|---|---|---|---|",
    ]
    for mode, r in rob.items():
        L.append(
            f"| {mode} | {r['n']} | {fmt(r['recall_before'], True)} | {fmt(r['recall_after'], True)} | {fmt(r['mean_score_before'])} | {fmt(r['mean_score_after'])} |"
        )
    if not rob:
        L.append("| (skipped) | | | | | |")
    L += [
        "",
        "`obfuscate`: javascript-obfuscator (string array, base64, hex identifiers) for JS, python-minifier for Python. "
        "`hook_to_runtime`: install hooks removed and their payload required from the main entry (npm) or moved into `__init__.py` (PyPI). "
        "Rows where the transform does not apply are excluded.",
        "",
        "## Drift (time split, monthly windows with >=10 of each class)",
        "",
        "| Month | n | malicious | Ensemble PR AUC | LightGBM PR AUC |",
        "|---|---|---|---|---|",
    ]
    for d in drift_rows:
        L.append(
            f"| {d['month']} | {d['n']} | {d['pos']} | {fmt(d['ensemble_pr_auc'])} | {fmt(d['lgbm_pr_auc'])} |"
        )
    if onnx:
        L += [
            "",
            "## Serving parity (time split encoder)",
            "",
            f"PyTorch fp16 GPU PR AUC {fmt(onnx['torch_pr_auc'])} vs ONNX int8 CPU "
            f"{fmt(onnx['onnx_pr_auc'])}; mean |delta p| {onnx['mean_abs_diff']:.4f}; CPU latency {onnx['ms_per_item']:.0f} ms/package (batch 1, 2 threads).",
        ]
    L += [
        "",
        "![PR](img/pr_time.png) ![Reliability](img/reliability_time.png)",
        "",
        "![Drift](img/drift.png) ![Robustness](img/robustness.png)",
        "",
    ]
    return "\n".join(L)


def onnx_parity(time_split: splits.Split) -> dict | None:
    from pkgsentry_ml import encoder
    from pkgsentry_ml.serve import Encoder

    src = MODELS / "enc_time/final"
    if not src.exists():
        return None
    dest = MODELS / "enc_time/onnx"
    if not (dest / "encoder.onnx").exists():
        export_quantized(src, dest)
    te = time_split.test.sample(min(400, len(time_split.test)), random_state=0)
    p_t = encoder.predict(src, te.code_text.tolist())
    enc = Encoder(dest)
    t0 = time.time()
    p_o = np.array([enc.proba([t])[0] for t in te.code_text])
    ms = (time.time() - t0) / len(te) * 1000
    y = te.label.to_numpy()
    return {
        "torch_pr_auc": metrics.safe_auc(metrics.average_precision_score, y, p_t),
        "onnx_pr_auc": metrics.safe_auc(metrics.average_precision_score, y, p_o),
        "mean_abs_diff": float(np.abs(p_t - p_o).mean()),
        "ms_per_item": ms,
    }


def export_quantized(src: Path, dest: Path) -> None:
    from onnxruntime.quantization import QuantType, quantize_dynamic

    from pkgsentry_ml import encoder

    encoder.export_onnx(src, dest)
    quantize_dynamic(str(dest / "encoder.onnx"), str(dest / "encoder.int8.onnx"), weight_type=QuantType.QInt8)
    (dest / "encoder.onnx").unlink()
    (dest / "encoder.int8.onnx").rename(dest / "encoder.onnx")


def final_bundle(df: pd.DataFrame, cols: list[str], use_encoder: bool, metrics_summary: dict) -> Path:
    """Production model: all non-OOD data; calibration slice = most recent 20% by date."""
    import hashlib

    from pkgsentry_ml import encoder

    base = df[~df.is_ood]
    tr, ca = splits._calib_by_time(base)
    booster = train.train_lgbm(tr, ca, cols)
    members_cal = [booster.predict(dataset.X(ca, cols))]
    dest = ROOT / "ml/models/current"
    if use_encoder:
        final = encoder.train(
            tr.code_text.tolist(),
            tr.label.tolist(),
            MODELS / "enc_final",
            log=lambda m: print(f"[final] {m}", flush=True),
        )
        members_cal.append(encoder.predict(final, ca.code_text.tolist()))
        export_quantized(final, dest)
    st = train.fit_stacker(members_cal, ca.label.to_numpy(), use_encoder=use_encoder)
    card = {
        "n_train": len(tr),
        "n_calib": len(ca),
        "features": len(cols),
        "encoder": "microsoft/unixcoder-base fine-tuned, ONNX int8" if use_encoder else None,
        "eval": metrics_summary,
    }
    train.save_bundle(dest, booster, cols, st, card)
    if (dest / "encoder.onnx").exists():
        card["encoder_sha256"] = hashlib.sha256((dest / "encoder.onnx").read_bytes()).hexdigest()
    card = {"version": bundle_version(dest), **card}
    (dest / "card.json").write_text(json.dumps(card, indent=2))
    return dest


def bundle_version(dest: Path) -> str:
    """Content identity of the whole served bundle (booster, features, stacker, encoder), not just one part."""
    import hashlib

    h = hashlib.sha256()
    for name in ("lgbm.txt", "features.json", "stacker.json", "encoder.onnx"):
        if (dest / name).exists():
            h.update(name.encode() + b"|" + hashlib.sha256((dest / name).read_bytes()).digest())
    return f"ens-{h.hexdigest()[:12]}"


def frozen_set(df: pd.DataFrame, time_split: splits.Split, cols: list[str]) -> None:
    """Small frozen numeric eval set for the CI regression check (features only; no code text)."""
    te = time_split.test.sample(min(600, len(time_split.test)), random_state=1)
    te[["label", *cols]].to_csv(ROOT / "ml/eval/frozen_eval.csv", index=False)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-encoder", action="store_true")
    ap.add_argument("--skip-robustness", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--final", action="store_true")
    a = ap.parse_args()
    import mlflow

    mlflow.set_tracking_uri(f"sqlite:///{(ROOT / 'mlflow.db').as_posix()}")
    mlflow.set_experiment("pkgsentry-eval")
    OUT.mkdir(parents=True, exist_ok=True)
    df = load_df(a.rebuild)
    cols = dataset.feature_columns(df)
    summary = dataset.summary(df)
    print(json.dumps(summary), flush=True)
    vol = volumes()
    split_res: dict = {}
    for sp in splits.all_splits(df):
        print(
            f"== split {sp.name}: train {len(sp.train)} calib {len(sp.calib)} test {len(sp.test)}", flush=True
        )
        with mlflow.start_run(run_name=sp.name):
            rows, extra = run_split(sp, cols, vol, use_encoder=not a.no_encoder)
            mlflow.log_params(
                {
                    "split": sp.name,
                    "n_train": len(sp.train),
                    "n_test": len(sp.test),
                    "encoder": not a.no_encoder,
                    **train.LGB_PARAMS,
                }
            )
            for model, m in rows.items():
                mlflow.log_metrics(
                    {
                        re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{model[:20]}.{k}"): v
                        for k, v in m.items()
                        if isinstance(v, float) and not math.isnan(v)
                    }
                )
        split_res[sp.name] = {"rows": rows, "extra": extra, "note": sp.note, "split": sp}
        for model, m in rows.items():
            print(
                f"   {model:34s} PR-AUC {fmt(m['pr_auc'])}  P@50 {fmt(m['precision@50/day'], True)}  R@50 {fmt(m['recall@50/day'], True)}",
                flush=True,
            )
    t = split_res["time"]
    t["extra"]["rows"] = t["rows"]
    rob = {} if a.skip_robustness else robustness(t["split"], cols, t["extra"], vol)
    drift_rows = drift(t["split"], t["extra"])
    onnx = None if a.no_encoder else onnx_parity(t["split"])
    plots(split_res, t["split"], drift_rows, rob)
    md = write_markdown(summary, split_res, vol, rob, drift_rows, onnx)
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs/BENCHMARKS.md").write_text(md)
    results = {
        "summary": summary,
        "volumes": vol,
        "robustness": rob,
        "drift": drift_rows,
        "onnx": onnx,
        "splits": {
            k: {
                "rows": v["rows"],
                "note": v["note"],
                "per_type": v["extra"]["per_type"],
                "reliability": v["extra"]["reliability"],
            }
            for k, v in split_res.items()
        },
    }
    (OUT / "results.json").write_text(json.dumps(results, indent=2, default=str))
    frozen_set(df, t["split"], cols)
    if a.final:
        headline = {
            k: t["rows"]["Ensemble (stacked + isotonic)"][k]
            for k in ("pr_auc", "roc_auc", "precision@50/day", "recall@50/day", "brier")
        }
        print("final bundle ->", final_bundle(df, cols, not a.no_encoder, {"time_split_ensemble": headline}))
    print("wrote docs/BENCHMARKS.md")


if __name__ == "__main__":
    main()
