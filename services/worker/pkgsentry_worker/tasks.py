"""Postgres-backed job queue (Procrastinate). One idempotent job per (ecosystem, name, version)."""

import tempfile
import time
from pathlib import Path

import procrastinate
from psycopg.types.json import Jsonb

from pkgsentry_core import db
from pkgsentry_core.config import settings
from pkgsentry_core.log import log
from pkgsentry_core.storage import put_file

from . import sandbox

app = procrastinate.App(connector=procrastinate.PsycopgConnector(conninfo=settings().database_url))


def job_key(ecosystem: str, name: str, version: str) -> str:
    return f"{ecosystem}:{name}:{version}"


def enqueue(release_id: int, ecosystem: str, name: str, version: str) -> None:
    try:
        analyze_release.configure(queueing_lock=job_key(ecosystem, name, version)).defer(
            release_id=release_id
        )
    except procrastinate.exceptions.AlreadyEnqueued:
        pass  # idempotent: same release already waiting


@app.task(name="analyze_release", retry=procrastinate.RetryStrategy(max_attempts=3, exponential_wait=10))
def analyze_release(release_id: int) -> None:
    with db.conn() as c:
        rel = c.execute("SELECT * FROM releases WHERE id = %s", (release_id,)).fetchone()
    if rel is None or rel["status"] == "scored":
        return  # idempotent
    meta = rel["metadata"]
    t0 = time.monotonic()
    try:
        if not rel["tarball_url"]:
            raise RuntimeError("no downloadable artifact")
        with tempfile.TemporaryDirectory(prefix="pkgsentry-", dir=settings().work_dir) as tmp:
            work = Path(tmp)
            # sandbox runs as uid 10001: it may create files here but not list the dir
            work.chmod(0o733)
            sandbox.fetch(work, rel["tarball_url"], meta.get("hash", ""))
            key = f"{rel['ecosystem']}/{rel['name']}/{rel['version']}/pkg.x"
            put_file(key, str(work / "pkg.x"))
            result = sandbox.analyze(work)
        if "error" in result:
            raise RuntimeError(result["error"])
    except Exception as e:
        with db.conn() as c:
            c.execute("UPDATE releases SET status='error', error=%s WHERE id=%s", (str(e)[:500], release_id))
        log.warning("analyze.failed", release_id=release_id, error=str(e))
        return

    from pkgsentry_ml.serve import scorer

    scored = scorer().score(rel["ecosystem"], rel["name"], meta, result)
    with db.conn() as c:
        c.execute(
            """INSERT INTO features (release_id, features, snippets) VALUES (%s, %s, %s)
               ON CONFLICT (release_id) DO UPDATE SET features=EXCLUDED.features, snippets=EXCLUDED.snippets, computed_at=now()""",
            (release_id, Jsonb(scored.features), Jsonb(result.get("snippets", []))),
        )
        c.execute(
            """INSERT INTO scores (release_id, score, model_version, reasons) VALUES (%s, %s, %s, %s)
               ON CONFLICT (release_id) DO UPDATE SET score=EXCLUDED.score, model_version=EXCLUDED.model_version,
               reasons=EXCLUDED.reasons, scored_at=now()""",
            (release_id, scored.score, scored.model_version, Jsonb(scored.reasons)),
        )
        c.execute(
            "UPDATE releases SET status='scored', tarball_key=%s, error=NULL WHERE id=%s", (key, release_id)
        )
        c.execute("SELECT pg_notify('scored', %s)", (str(release_id),))
    log.info(
        "analyze.scored",
        release_id=release_id,
        name=rel["name"],
        score=round(scored.score, 4),
        secs=round(time.monotonic() - t0, 2),
    )
    if scored.score >= settings().alert_threshold:
        from .alerts import notify_watchers

        notify_watchers(release_id)
