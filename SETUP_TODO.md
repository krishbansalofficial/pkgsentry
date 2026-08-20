# Setup TODO (things only you can do)

Everything below is optional for local use. `docker compose up` works without any of it, using mocks:
emails are logged, Bluesky posts are logged, and Sentry is off.

## Accounts / keys

1. **GitHub OAuth app** (web sign-in): create at https://github.com/settings/developers.
   Callback: `http://localhost:3000/api/auth/callback/github` (and your prod domain).
   Put `AUTH_GITHUB_ID`, `AUTH_GITHUB_SECRET` in `apps/web/.env.local` (and Vercel).
2. **Neon Postgres**: create a project, give me/your env the pooled `DATABASE_URL`.
3. **Cloudflare R2**: bucket `pkgsentry` + API token → `S3_ENDPOINT`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`.
4. **Fly.io**: run `fly auth login` once (needed for `fly deploy`, see `infra/DEPLOY.md`).
5. **Vercel**: run `npx vercel login` once in `apps/web`.
6. **Resend** (watchlist emails): API key → `RESEND_API_KEY`, plus a verified sender domain → `ALERT_FROM_EMAIL`.
7. **Bluesky bot**: create the account and an app password → `BLUESKY_HANDLE`, `BLUESKY_APP_PASSWORD`.
8. **Sentry** (optional): DSNs → `SENTRY_DSN` (API/worker), `NEXT_PUBLIC_SENTRY_DSN` (web).
9. **GitHub App**: create from `github-app/app.yml`, download the private key, and set `APP_ID`, `PRIVATE_KEY`, `WEBHOOK_SECRET`.

## Data access

10. **Backstabber's Knife Collection**: access is by request from its authors
    (https://dasfreak.github.io/Backstabbers-Knife-Collection/). Not available to the build, so it was skipped.
    The corpus uses the Datadog dataset plus OSV MAL records instead.

## Environment notes (already handled, FYI)

- MinIO no longer publishes pullable Docker images, so local S3 uses SeaweedFS's S3 gateway (same boto3 code path).
- Five Datadog samples have Windows-invalid paths (trailing dots) and were skipped on this machine.
- Port 5432 was taken by another local Postgres, so compose maps Postgres to **5433**.
