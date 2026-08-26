# Model card: PkgSentry ensemble

- **Version:** `ens-20261129-7b455d7` (trained 2026-11-29T18:37:35.365555+00:00)
- **Members:** LightGBM over 77 static/manifest/typosquat features; microsoft/unixcoder-base fine-tuned, ONNX int8
- **Combiner:** logistic-regression stack over member logits, then isotonic calibration (stored as JSON, no pickle)
- **Training data:** 8856 rows + 2221 calibration rows (the most recent 20% by date), excluding OOD samples
- **Encoder artifact sha256:** `e507439bd36ee14f9e8b5a7372604e524ea72e5ecc709e994bbadb28bea0ba89`

## Intended use

Ranking newly published npm/PyPI releases for **human review**. Scores are not verdicts. Nothing is published or
reported without a human label.

## Data

- Malicious: DataDog malicious-software-packages-dataset (stratified subset of 5,953 after dedup)
  and 450 OSV MAL packages outside Datadog (evaluation only).
- Benign: random versions (2021-06 to 2026-11) of top-10k packages, random ordinary packages, and 185 hard negatives
  (native builds, binary-downloading installers, telemetry, minified bundles, credential tooling). Names in OSV MAL or Datadog are excluded.
- Dedup by whitespace-normalized code hashes; campaigns = packages sharing rare code hashes or a name.
- Known label noise: "benign" random packages are unlabeled; a small fraction may be undiscovered malware.

## Performance (time split, ensemble)

| Metric | Value |
|---|---|
| PR AUC | 0.939 |
| ROC AUC | 0.938 |
| Brier | 0.102 |
| Recall @50 alerts/day | 46.8% |
| Precision @50 alerts/day (point / 95% lower bound) | 54.7% / 44.6% |
| FPR on hard negatives at that threshold | 0.0% |
| OOD PR AUC (OSV MAL outside Datadog) | 0.733 |

All splits, baselines, per-attack-type recall, robustness and drift: [BENCHMARKS.md](BENCHMARKS.md).

## Limitations

- Static only: runtime-fetched second stages and fully dynamic code assembly are invisible.
- OOD performance is clearly lower than in-distribution. New campaign styles need retraining (the drift section quantifies decay).
- Registry-history signals (maintainer takeover, manifest confusion) are shown as context, not scored, because training data lacks them.
- Datadog dates are discovery dates; benign dates are publish dates.

## Explainability

TreeSHAP contributions for LightGBM (top 15 stored per release) and occlusion attributions over install/entry-file
lines for the encoder (stored for alerts).
