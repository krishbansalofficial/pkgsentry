# Security

## Handling live malware

PkgSentry downloads packages that may be live malware. The rules:

1. **Nothing is ever executed.** No `npm install`, no `pip install`, no imports, no install scripts. Analysis is
   static text/byte inspection plus parsers (GuardDog/semgrep, javascript-obfuscator and python-minifier for the
   robustness eval), none of which run package code.
2. **The host never unpacks package bytes.** Download (`fetch`) and unpacking/analysis (`analyze`) run in the
   `pkgsentry-sandbox` container:
   - network is on for `fetch` only (https, host allowlist `registry.npmjs.org`, `files.pythonhosted.org`, size cap, hash check)
   - `--network none` for analysis
   - `--read-only` root, `/scratch` and `/tmp` as `noexec,nosuid,nodev` tmpfs
   - uid 10001, `--cap-drop ALL`, `no-new-privileges`
   - CPU, memory, swap and pid limits, wall-clock timeout + kill
   - exactly one bind mount (the job's work dir)
   These properties are tested against a real container in `tests/test_sandbox_isolation.py`.
3. **Archive safety:** path traversal and absolute paths are dropped, symlinks/hardlinks/devices are skipped,
   files are written read-only, byte and file-count budgets stop zip bombs, nesting depth is capped.
4. **Neutered at rest:** tarballs are stored XOR-encoded (on disk and in S3) and sandbox results are
   zlib-compressed. That way antivirus and people can't trip over plaintext payloads. The Datadog training zips stay encrypted
   (password `infected`) and are only decrypted inside the sandbox.
5. **Rendering:** suspicious code shown in the web UI goes through Shiki, which HTML-escapes it (covered by a
   unit test). Registry-provided URLs are rendered as text, not links.

## Service security

- Public API endpoints are read-only and rate limited (slowapi). Write endpoints require a server-to-server
  bearer token held only by the Next.js server and the GitHub App, plus the GitHub login of the signed-in user.
  Labeling is restricted to `ADMIN_USERS`.
- The API refuses to boot with the development default secrets when `ENV` is not `dev`.
- The GitHub App requests read-only scopes except pull request comments.
- Only human-confirmed detections are published (Bluesky, detections page). Draft abuse reports are generated
  for a human to submit; PkgSentry never files them itself.
- Sentry is off without a DSN; events are scrubbed of cookies, headers, bodies and user identity.

## Known limits

- Static analysis misses payloads fetched at runtime from a remote server, and code that only assembles itself at runtime
  (see the robustness section of `docs/BENCHMARKS.md`).
- The containerized worker uses the host Docker socket to start sibling sandbox containers. Anyone who compromises
  the worker process can control the Docker daemon. The worker only handles registry metadata (never package bytes),
  but production should run it on a dedicated VM (as the Fly setup does).

## Reporting

Please report vulnerabilities privately via GitHub security advisories on this repository.
