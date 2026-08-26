"""Write README.md, docs/MODEL_CARD.md and RESUME.md from actual run outputs.

Numbers come only from ml/eval/results/results.json (make eval), ml/models/current/card.json and the live
database. Missing live metrics stay as explicit placeholders. Re-run after every `make eval`.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
R = json.loads((ROOT / "ml/eval/results/results.json").read_text())
CARD_P = ROOT / "ml/models/current/card.json"
CARD = json.loads(CARD_P.read_text()) if CARD_P.exists() else {}
ENS = "Ensemble (stacked + isotonic)"
SPLIT_NAMES = {
    "time": "Time split (train before cutoff, test after)",
    "campaign": "Campaign holdout",
    "cross:npm->pypi": "Cross-ecosystem: train npm → test PyPI",
    "cross:pypi->npm": "Cross-ecosystem: train PyPI → test npm",
    "ood": "OOD: OSV MAL records not in Datadog",
}


def f3(v) -> str:
    return "n/a" if v is None or v != v else f"{v:.3f}"


def pct(v) -> str:
    return "n/a" if v is None or v != v else f"{v * 100:.1f}%"


def live() -> dict:
    try:
        from pkgsentry_core.live import live_metrics

        return live_metrics()
    except Exception:
        return {}


def best_baseline(rows: dict) -> tuple[str, dict]:
    b = {k: v for k, v in rows.items() if k[:2] in ("A ", "B1", "B2", "B3")}
    return max(b.items(), key=lambda kv: kv[1]["pr_auc"] if kv[1]["pr_auc"] == kv[1]["pr_auc"] else -1)


def headline_table() -> str:
    L = [
        "| Evaluation | Best baseline (PR AUC) | LightGBM | Encoder | **Ensemble** | Ensemble recall @50/day |",
        "|---|---|---|---|---|---|",
    ]
    for k, name in SPLIT_NAMES.items():
        if k not in R["splits"]:
            continue
        rows = R["splits"][k]["rows"]
        bn, bv = best_baseline(rows)
        L.append(
            f"| {name} | {f3(bv['pr_auc'])} ({bn.split(' ', 1)[1] if ' ' in bn else bn}) | {f3(rows.get('M1 LightGBM', {}).get('pr_auc'))} | "
            f"{f3(rows.get('M2 UniXcoder encoder', {}).get('pr_auc'))} | **{f3(rows[ENS]['pr_auc'])}** | {pct(rows[ENS]['recall@50/day'])} |"
        )
    return "\n".join(L)


def robustness_lines() -> str:
    rob = R.get("robustness") or {}
    if not rob:
        return "_Robustness not run in the last eval._"
    L = ["| Transform | n | Recall before | Recall after |", "|---|---|---|---|"]
    for m, r in rob.items():
        L.append(f"| {m} | {r['n']} | {pct(r['recall_before'])} | {pct(r['recall_after'])} |")
    return "\n".join(L)


def drift_line() -> str:
    d = [x for x in R.get("drift") or [] if x["ensemble_pr_auc"] == x["ensemble_pr_auc"]]
    if len(d) < 2:
        return "Not enough monthly windows with both classes for a drift curve."
    first, last = d[0], d[-1]
    lo = min(d, key=lambda x: x["ensemble_pr_auc"])
    return (
        f"Monthly ensemble PR AUC after the cutoff goes from {f3(first['ensemble_pr_auc'])} ({first['month']}) to "
        f"{f3(last['ensemble_pr_auc'])} ({last['month']}); the lowest month is {lo['month']} at {f3(lo['ensemble_pr_auc'])} "
        f"(see `docs/img/drift.png`)."
    )


def live_table(lv: dict) -> str:
    items = [
        ("Releases scored", lv.get("releases_scored_total")),
        ("Releases scored / hour (avg)", lv.get("releases_scored_per_hour_avg")),
        (
            "Ingest → score latency p50 / p90 (s)",
            f"{lv.get('ingest_to_score_seconds_p50')} / {lv.get('ingest_to_score_seconds_p90')}"
            if lv.get("ingest_to_score_seconds_p50") is not None
            else None,
        ),
        (
            "Live alert precision (review labels)",
            pct(lv["alert_precision"]) if lv.get("alert_precision") is not None else None,
        ),
        (
            "Coverage of new OSV MAL entries (flagged)",
            pct(lv["osv_coverage_flagged"]) if lv.get("osv_coverage_flagged") is not None else None,
        ),
        (
            "Detection lead vs OSV p50 / p90 (h)",
            f"{lv.get('detection_lead_vs_osv_hours_p50')} / {lv.get('detection_lead_vs_osv_hours_p90')}"
            if lv.get("detection_lead_vs_osv_hours_p50") is not None
            else None,
        ),
    ]
    L = ["| Live metric | Value |", "|---|---|"]
    L += [f"| {k} | {v if v is not None else '_pending: needs more live data_'} |" for k, v in items]
    return "\n".join(L)


def main() -> None:
    s = R["summary"]
    t = R["splits"]["time"]["rows"]
    ood = R["splits"].get("ood", {}).get("rows", {})
    vol = R["volumes"]
    lv = live()
    stamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    onnx = R.get("onnx")

    readme = f"""# PkgSentry

**Realtime ML malware detection for every new npm and PyPI release.**

Live: `https://<your-vercel-domain>` (see `infra/DEPLOY.md`) · API docs: `/docs` on the API

PkgSentry follows the npm changes feed and PyPI's RSS feeds, downloads every new release inside a locked-down
sandbox, extracts static signals (install hooks, exfiltration endpoints, credential/wallet access, obfuscation,
typosquats), and scores the release with a LightGBM + fine-tuned UniXcoder ensemble. Scores and explanations show up
in a live dashboard within minutes. Watchlist owners get email alerts, and a GitHub App comments on PRs that add risky dependencies.
Package code is **never executed**.

## Architecture

```mermaid
flowchart LR
  subgraph Registries
    NPM[npm replicate _changes]
    PYPI[PyPI RSS + JSON API]
  end
  NPM & PYPI --> P[pollers]
  P -->|upsert release + enqueue<br/>idempotent per eco:name:version| Q[(Postgres<br/>releases + Procrastinate queue)]
  Q --> W[analysis workers]
  W -->|fetch: network on, host allowlist| SB1[sandbox container]
  W -->|analyze: --network none, read-only,<br/>tmpfs, uid 10001, caps dropped| SB2[sandbox container]
  SB1 -->|XOR-neutered tarball| S3[(R2 / S3)]
  SB2 -->|features, snippets, code text| W
  W -->|LightGBM + ONNX encoder → stack → isotonic<br/>SHAP + line attributions| Q
  Q -->|LISTEN/NOTIFY| API[FastAPI]
  API -->|SSE feed, search, stats| WEB[Next.js dashboard]
  API --> GH[GitHub App PR comments]
  W --> EM[Resend email alerts]
  API -->|human-confirmed only| BS[Bluesky bot]
  OSV[OSV MAL feed] --> Q
```

## How it works

1. **Ingest.** npm: `replicate.npmjs.com/registry/_changes` with a persisted numeric sequence. PyPI: `rss/updates.xml`
   and `rss/packages.xml` every 60–120 s, then the JSON API. 429s back off with full jitter. Each release becomes one
   idempotent job keyed by `ecosystem:name:version` (Procrastinate on the same Postgres).
2. **Sandbox.** The download runs in one container (network on, only `registry.npmjs.org` / `files.pythonhosted.org`, hash
   check). Unpacking and static analysis run in a second container with `--network none`, read-only root, tmpfs scratch,
   a non-root uid, all caps dropped, CPU/memory/pid limits and a timeout. Archives are extracted with traversal, link and bomb guards.
3. **Features.** Install hooks (npm scripts, `setup.py` cmdclass, `.pth`). Network, child-process, eval/`Function`,
   dynamic import, and base64/hex decoding call sites (also counted separately for install-time files). Env, credential-file, SSH-key,
   browser-profile and wallet references. Exfil endpoints, entropy, long encoded strings, minification, binaries and odd file
   types. Typosquat distance to the top-10k packages (Levenshtein, keyboard-adjacency distance, affix/separator/scope
   tricks). Manifest and repo-link consistency. Registry history (new or replaced maintainers, manifest confusion, package age)
   is computed live and shown as context.
4. **Models.** LightGBM on the static features. UniXcoder (125M) fine-tuned on install scripts and entry files (fp16,
   batch 8 × accumulation 4, max length 512, resumable on an 8 GB laptop GPU). The two are stacked with logistic regression
   and calibrated with isotonic regression. Serving is CPU-only: LightGBM + an int8 ONNX encoder in the worker.
5. **Explain & act.** TreeSHAP reasons and occlusion line attributions are stored with every alert. A human labels alerts
   in the review queue. Labels drive live precision, the Bluesky bot and draft npm/PyPI/OSSF reports.

## Benchmarks

From the last `make eval` (full tables, per-attack-type breakdown and plots in [docs/BENCHMARKS.md](docs/BENCHMARKS.md)).
Corpus: {s["rows"]:,} deduplicated package versions ({s["by_ecosystem"]["npm"]["malicious"]:,} npm + {s["by_ecosystem"]["pypi"]["malicious"]:,} PyPI
malicious from the Datadog dataset; {s["by_ecosystem"]["npm"]["benign"]:,} npm + {s["by_ecosystem"]["pypi"]["benign"]:,} PyPI benign including
{s["hard_negatives"]} hard negatives), grouped into {s["n_campaigns"]:,} malware campaigns, plus {s["ood"]} OOD samples.

{headline_table()}

PR AUC is the headline metric. "@50/day" is recall at a budget of 50 alerts per day, using live volumes measured by the
poller ({vol["benign_per_day"]:,.0f} releases/day) and OSV MAL publications ({vol["malicious_per_day"]:.1f}/day).

### Robustness (time-split models, known malware re-scored after transformation)

{robustness_lines()}

### Drift

{drift_line()}

### Live track record (as of {stamp})

{live_table(lv)}

## Tradeoffs

- **Why time splits:** random splits leak campaign siblings between train and test and overstate accuracy. Headline numbers
  train on the past and test on the future. Campaigns that start before the cutoff are removed from training, and campaign
  and cross-ecosystem holdouts are reported next to it.
- **Why PR AUC:** malware is a tiny share of releases (~{vol["malicious_per_day"] / vol["benign_per_day"] * 100:.3f}% by the measured
  volumes). ROC AUC rewards ranking the huge benign mass, while PR AUC and precision at a fixed alert budget measure what a
  reviewer actually experiences. The test sets cannot resolve FPR below ~1/n, so BENCHMARKS also reports a rule-of-three lower bound on precision.
- **Why static-only analysis:** running install scripts would need a fully instrumented VM per release, at a cost and risk that a
  free-tier service can't carry. Static analysis is cheap, safe and fast. The robustness table shows what it gives up.
- **Why ONNX on CPU:** the worker runs on a small always-on VM. Int8 ONNX keeps the encoder small and fast with no GPU
  {f"(PR AUC {f3(onnx['torch_pr_auc'])} PyTorch fp16 vs {f3(onnx['onnx_pr_auc'])} ONNX int8, {onnx['ms_per_item']:.0f} ms/package)" if onnx else ""}.
- **Registry history is context, not a model input:** removed malware has no registry history, so training on it would teach
  "missing history = malicious".

## Run it

```sh
docker compose up --build          # web :3000, API :8000/docs, seeded demo data, live pollers
make setup && make data && make eval   # rebuild the corpus in the sandbox and regenerate every benchmark
make test                          # pytest (incl. sandbox isolation) + vitest
```

Deployment (Vercel, Fly.io, Neon, R2): [infra/DEPLOY.md](infra/DEPLOY.md). Things that need your accounts: [SETUP_TODO.md](SETUP_TODO.md).

## Safety

Packages may be live malware. Nothing is installed, imported or executed, and the host never unpacks package bytes.
Tarballs are stored XOR-neutered, and Datadog samples stay encrypted until they are inside the sandbox. Only human-confirmed
detections are published. Details: [SECURITY.md](SECURITY.md). Model details: [docs/MODEL_CARD.md](docs/MODEL_CARD.md).
"""
    (ROOT / "README.md").write_text(readme, encoding="utf-8")

    card = f"""# Model card: PkgSentry ensemble

- **Version:** `{CARD.get("version", "n/a")}` (trained {CARD.get("trained_at", "n/a")})
- **Members:** LightGBM over {CARD.get("features", "n/a")} static/manifest/typosquat features; {CARD.get("encoder") or "no encoder"}
- **Combiner:** logistic-regression stack over member logits, then isotonic calibration (stored as JSON, no pickle)
- **Training data:** {CARD.get("n_train", "n/a")} rows + {CARD.get("n_calib", "n/a")} calibration rows (the most recent 20% by date), excluding OOD samples
- **Encoder artifact sha256:** `{CARD.get("encoder_sha256", "n/a")}`

## Intended use

Ranking newly published npm/PyPI releases for **human review**. Scores are not verdicts. Nothing is published or
reported without a human label.

## Data

- Malicious: DataDog malicious-software-packages-dataset (stratified subset of {s["by_ecosystem"]["npm"]["malicious"] + s["by_ecosystem"]["pypi"]["malicious"]:,} after dedup)
  and {s["ood"]} OSV MAL packages outside Datadog (evaluation only).
- Benign: random versions (2021-06 to 2026-11) of top-10k packages, random ordinary packages, and {s["hard_negatives"]} hard negatives
  (native builds, binary-downloading installers, telemetry, minified bundles, credential tooling). Names in OSV MAL or Datadog are excluded.
- Dedup by whitespace-normalized code hashes; campaigns = packages sharing rare code hashes or a name.
- Known label noise: "benign" random packages are unlabeled; a small fraction may be undiscovered malware.

## Performance (time split, ensemble)

| Metric | Value |
|---|---|
| PR AUC | {f3(t[ENS]["pr_auc"])} |
| ROC AUC | {f3(t[ENS]["roc_auc"])} |
| Brier | {f3(t[ENS]["brier"])} |
| Recall @50 alerts/day | {pct(t[ENS]["recall@50/day"])} |
| Precision @50 alerts/day (point / 95% lower bound) | {pct(t[ENS]["precision@50/day"])} / {pct(t[ENS]["precision@50/day_lb"])} |
| FPR on hard negatives at that threshold | {pct(t[ENS]["fpr_hard_neg"])} |
| OOD PR AUC (OSV MAL outside Datadog) | {f3(ood.get(ENS, {}).get("pr_auc"))} |

All splits, baselines, per-attack-type recall, robustness and drift: [BENCHMARKS.md](BENCHMARKS.md).

## Limitations

- Static only: runtime-fetched second stages and fully dynamic code assembly are invisible.
- OOD performance is clearly lower than in-distribution. New campaign styles need retraining (the drift section quantifies decay).
- Registry-history signals (maintainer takeover, manifest confusion) are shown as context, not scored, because training data lacks them.
- Datadog dates are discovery dates; benign dates are publish dates.

## Explainability

TreeSHAP contributions for LightGBM (top 15 stored per release) and occlusion attributions over install/entry-file
lines for the encoder (stored for alerts).
"""
    (ROOT / "docs/MODEL_CARD.md").write_text(card, encoding="utf-8")

    bb_name, bb = best_baseline(t)
    resume = f"""# Resume bullets (numbers from `make eval` on {stamp}; live metrics fill in as the track record grows)

- Built **PkgSentry**, a realtime malware detector for npm and PyPI. It ingests every new release
  (~{vol["benign_per_day"]:,.0f}/day measured) through Postgres-backed idempotent job queues, and does static analysis in a hardened Docker sandbox
  (no network, read-only root, non-root, caps dropped). Ingest-to-score latency is p50 {f"{lv['ingest_to_score_seconds_p50'] / 60:.1f} min" if lv.get("ingest_to_score_seconds_p50") is not None else "[live p50]"}.
- Trained a LightGBM + fine-tuned UniXcoder (125M, fp16 on an 8 GB laptop GPU) stacked ensemble with isotonic calibration on
  {s["rows"]:,} deduplicated packages grouped into {s["n_campaigns"]:,} campaigns. It reaches **{f3(t[ENS]["pr_auc"])} PR AUC** on a strict time
  split vs {f3(bb["pr_auc"])} for the best rule baseline ({bb_name}), and **{f3(ood.get(ENS, {}).get("pr_auc"))}** on out-of-distribution OSV malware.
- Shipped explainable alerts (TreeSHAP and code-line attributions) to a Next.js dashboard with SSE, a GitHub App for PR dependency
  checks, and a human-in-the-loop review queue. Live alert precision is {pct(lv["alert_precision"]) if lv.get("alert_precision") is not None else "[live precision]"}
  and the median detection lead vs OSV is {lv.get("detection_lead_vs_osv_hours_p50") if lv.get("detection_lead_vs_osv_hours_p50") is not None else "[live lead]"} h.
"""
    (ROOT / "RESUME.md").write_text(resume, encoding="utf-8")
    print("wrote README.md, docs/MODEL_CARD.md, RESUME.md")


if __name__ == "__main__":
    main()
