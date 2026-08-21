# Deploying PkgSentry (free tiers)

| Piece | Where | Notes |
|---|---|---|
| Web (Next.js) | Vercel | `apps/web` |
| API (FastAPI) | Fly.io `pkgsentry-api` | `shared-cpu-1x`, 512 MB, 1 machine always on |
| Pollers + workers | Fly.io `pkgsentry-worker` | no HTTP service, so it is never auto-stopped; runs its own `dockerd` for the sandbox |
| Postgres | Neon | Procrastinate queue lives in the same DB |
| Object storage | Cloudflare R2 | tarballs (XOR-neutered) and the model bundle |

Run every command from the repo root. Anything that needs your accounts is also listed in `SETUP_TODO.md`.

## 1. Postgres (Neon)

```sh
# create a project at https://console.neon.tech, copy the pooled connection string, then:
export DATABASE_URL='postgresql://USER:PASS@HOST/neondb?sslmode=require'
.venv/bin/python -m pkgsentry_worker.main migrate        # schema + procrastinate + bucket check
.venv/bin/python -m pkgsentry_worker.osv                 # load OSV MAL records (live metrics)
```

## 2. Object storage (Cloudflare R2)

Create bucket `pkgsentry` and an R2 API token (Object Read & Write). Then push the model bundle:

```sh
export S3_ENDPOINT=https://<ACCOUNT_ID>.r2.cloudflarestorage.com S3_BUCKET=pkgsentry \
       S3_ACCESS_KEY=<key id> S3_SECRET_KEY=<secret>
.venv/bin/python scripts/push_model.py
```

## 3. API + workers (Fly.io)

```sh
fly auth login
fly apps create pkgsentry-api && fly apps create pkgsentry-worker
TOKEN=$(python -c "import secrets;print(secrets.token_urlsafe(32))")
for app in pkgsentry-api pkgsentry-worker; do
  fly secrets set -a $app DATABASE_URL="$DATABASE_URL" S3_ENDPOINT="$S3_ENDPOINT" S3_BUCKET=pkgsentry \
    S3_ACCESS_KEY="$S3_ACCESS_KEY" S3_SECRET_KEY="$S3_SECRET_KEY" API_INTERNAL_TOKEN="$TOKEN" \
    PUBLIC_BASE_URL=https://<your-vercel-domain> CORS_ORIGINS=https://<your-vercel-domain> \
    ADMIN_USERS=<your github login> SENTRY_DSN="${SENTRY_DSN:-}" RESEND_API_KEY="${RESEND_API_KEY:-}" \
    BLUESKY_HANDLE="${BLUESKY_HANDLE:-}" BLUESKY_APP_PASSWORD="${BLUESKY_APP_PASSWORD:-}"
done
fly deploy -c infra/fly.api.toml --dockerfile infra/Dockerfile.python --build-target api .
fly deploy -c infra/fly.worker.toml --dockerfile infra/Dockerfile.worker .
fly logs -a pkgsentry-worker   # expect npm.poll / pypi.poll / analyze.scored lines
```

The API refuses to start with the dev default token or S3 secret when `ENV=production`.

The worker machine runs `dockerd` inside the Fly VM (Firecracker), so the sandbox keeps the same isolation
flags as locally: `--network none` for analysis, read-only root, tmpfs, uid 10001, all caps dropped.
If Docker-in-Fly is unavailable on your plan, run the worker on any small VM with Docker using
`docker compose up poller worker` against the same Neon/R2 settings.

## 4. Web (Vercel)

```sh
cd apps/web && npx vercel link
for k in API_URL NEXT_PUBLIC_API_URL API_INTERNAL_TOKEN ADMIN_USERS AUTH_SECRET AUTH_GITHUB_ID AUTH_GITHUB_SECRET NEXT_PUBLIC_SENTRY_DSN; do
  npx vercel env add $k production
done
# API_URL / NEXT_PUBLIC_API_URL = https://pkgsentry-api.fly.dev ; AUTH_SECRET = `npx auth secret`
npx vercel --prod
```

GitHub OAuth app: Homepage `https://<domain>`, callback `https://<domain>/api/auth/callback/github`.

## 5. GitHub App

Create it from `github-app/app.yml` (contents: read, metadata: read, pull_requests: write; event: pull_request),
download the private key, and deploy `github-app/Dockerfile` (e.g. as a third Fly app) with
`APP_ID`, `PRIVATE_KEY`, `WEBHOOK_SECRET`, `PKGSENTRY_API_URL`, `PKGSENTRY_API_TOKEN=$TOKEN`, `PKGSENTRY_PUBLIC_URL`.

## Local

`docker compose up --build` runs everything with seeded demo data: web on :3000, API on :8000 (`/docs`).
