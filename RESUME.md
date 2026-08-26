# Resume bullets (numbers from `make eval` on 2026-11-29 18:38 UTC; live metrics fill in as the track record grows)

- Built **PkgSentry**, a realtime malware detector for npm and PyPI. It ingests every new release
  (~16,687/day measured) through Postgres-backed idempotent job queues, and does static analysis in a hardened Docker sandbox
  (no network, read-only root, non-root, caps dropped). Ingest-to-score latency is p50 14.4 min.
- Trained a LightGBM + fine-tuned UniXcoder (125M, fp16 on an 8 GB laptop GPU) stacked ensemble with isotonic calibration on
  11,527 deduplicated packages grouped into 3,319 campaigns. It reaches **0.939 PR AUC** on a strict time
  split vs 0.747 for the best rule baseline (B2 install hook + network), and **0.733** on out-of-distribution OSV malware.
- Shipped explainable alerts (TreeSHAP and code-line attributions) to a Next.js dashboard with SSE, a GitHub App for PR dependency
  checks, and a human-in-the-loop review queue. Live alert precision is [live precision]
  and the median detection lead vs OSV is [live lead] h.
