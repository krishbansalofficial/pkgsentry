# PkgSentry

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
Corpus: 11,527 deduplicated package versions (3,540 npm + 2,413 PyPI
malicious from the Datadog dataset; 2,737 npm + 2,837 PyPI benign including
185 hard negatives), grouped into 3,319 malware campaigns, plus 450 OOD samples.

| Evaluation | Best baseline (PR AUC) | LightGBM | Encoder | **Ensemble** | Ensemble recall @50/day |
|---|---|---|---|---|---|
| Time split (train before cutoff, test after) | 0.747 (install hook + network) | 0.911 | 0.929 | **0.939** | 46.8% |
| Campaign holdout | 0.741 (install hook + network) | 0.986 | 0.983 | **0.992** | 77.5% |
| Cross-ecosystem: train npm → test PyPI | 0.619 (install hook + network) | 0.920 | 0.946 | **0.953** | 56.6% |
| Cross-ecosystem: train PyPI → test npm | 0.820 (install hook + network) | 0.915 | 0.943 | **0.944** | 43.4% |
| OOD: OSV MAL records not in Datadog | 0.410 (install hook + network) | 0.525 | 0.779 | **0.733** | 11.3% |

PR AUC is the headline metric. "@50/day" is recall at a budget of 50 alerts per day, using live volumes measured by the
poller (16,687 releases/day) and OSV MAL publications (47.0/day).

### Robustness (time-split models, known malware re-scored after transformation)

| Transform | n | Recall before | Recall after |
|---|---|---|---|
| obfuscate | 249 | 47.0% | 55.4% |
| hook_to_runtime | 143 | 58.7% | 19.6% |

### Drift

Monthly ensemble PR AUC after the cutoff goes from 0.995 (2025-12) to 0.336 (2026-10); the lowest month is 2026-10 at 0.336 (see `docs/img/drift.png`).

### Live track record (as of 2026-11-29 18:38 UTC)

| Live metric | Value |
|---|---|
| Releases scored | 6655 |
| Releases scored / hour (avg) | 537.2 |
| Ingest → score latency p50 / p90 (s) | 865.92 / 1278.47 |
| Live alert precision (review labels) | _pending: needs more live data_ |
| Coverage of new OSV MAL entries (flagged) | _pending: needs more live data_ |
| Detection lead vs OSV p50 / p90 (h) | _pending: needs more live data_ |

## Tradeoffs

- **Why time splits:** random splits leak campaign siblings between train and test and overstate accuracy. Headline numbers
  train on the past and test on the future. Campaigns that start before the cutoff are removed from training, and campaign
  and cross-ecosystem holdouts are reported next to it.
- **Why PR AUC:** malware is a tiny share of releases (~0.281% by the measured
  volumes). ROC AUC rewards ranking the huge benign mass, while PR AUC and precision at a fixed alert budget measure what a
  reviewer actually experiences. The test sets cannot resolve FPR below ~1/n, so BENCHMARKS also reports a rule-of-three lower bound on precision.
- **Why static-only analysis:** running install scripts would need a fully instrumented VM per release, at a cost and risk that a
  free-tier service can't carry. Static analysis is cheap, safe and fast. The robustness table shows what it gives up.
- **Why ONNX on CPU:** the worker runs on a small always-on VM. Int8 ONNX keeps the encoder small and fast with no GPU
  (PR AUC 0.920 PyTorch fp16 vs 0.890 ONNX int8, 510 ms/package).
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
