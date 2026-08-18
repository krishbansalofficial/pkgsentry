"""PkgSentry API. OpenAPI docs at /docs.

Auth model: public read endpoints are anonymous and rate limited. User/admin endpoints require the
server-to-server bearer token (held by the Next.js server after GitHub OAuth, and by the GitHub App)
plus an X-User header with the GitHub login; admins are settings.admin_users.
"""

import asyncio
import hmac
import json
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from pkgsentry_core import db
from pkgsentry_core.config import settings
from pkgsentry_core.live import live_metrics
from pkgsentry_core.log import init_sentry, log, setup_logging

from .reports import drafts

setup_logging()
init_sentry(settings().sentry_dsn)
settings().assert_production_safe()
limiter = Limiter(key_func=get_remote_address, default_limits=["120/minute"])
app = FastAPI(
    title="PkgSentry API",
    version="0.1.0",
    description="Realtime ML malware detection for new npm and PyPI releases.",
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings().cors_origins.split(","),
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["*"],
)

Ecosystem = Literal["npm", "pypi"]
NAME_RE = r"^(@[a-z0-9][a-z0-9_.-]*/)?[A-Za-z0-9][A-Za-z0-9_.-]{0,213}$"
SCORE_SQL = """SELECT r.id, r.version, r.status, s.score, s.reasons, l.label FROM releases r
               LEFT JOIN scores s ON s.release_id = r.id LEFT JOIN labels l ON l.release_id = r.id
               WHERE r.ecosystem = %s AND r.name = %s"""
RESULTS = Path(__file__).resolve().parents[3] / "ml/eval/results/results.json"

FEED_SQL = """SELECT r.id, r.ecosystem, r.name, r.version, r.published_at, r.discovered_at, s.score, s.scored_at,
                     s.model_version, s.reasons, l.label
              FROM scores s JOIN releases r ON r.id = s.release_id LEFT JOIN labels l ON l.release_id = r.id"""


# ---------- auth ----------
class User(BaseModel):
    login: str
    email: str | None = None
    is_admin: bool = False


def user(
    authorization: Annotated[str | None, Header()] = None,
    x_user: Annotated[str | None, Header()] = None,
    x_user_email: Annotated[str | None, Header()] = None,
) -> User:
    token = (authorization or "").removeprefix("Bearer ").strip()
    if not token or not hmac.compare_digest(token, settings().api_internal_token):
        raise HTTPException(401, "missing or invalid service token")
    if not x_user:
        raise HTTPException(401, "missing X-User")
    admins = {a.strip().lower() for a in settings().admin_users.split(",") if a.strip()}
    return User(login=x_user, email=x_user_email, is_admin=x_user.lower() in admins)


def admin(u: Annotated[User, Depends(user)]) -> User:
    if not u.is_admin:
        raise HTTPException(403, "admin only")
    return u


def _row(r: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in r.items()}


# ---------- public ----------
@app.get("/health")
def health() -> dict:
    with db.conn() as c:
        c.execute("SELECT 1")
        lag = c.execute(
            "SELECT extract(epoch FROM now() - max(discovered_at)) AS s FROM releases"
        ).fetchone()["s"]
    return {"ok": True, "seconds_since_last_ingest": None if lag is None else round(float(lag), 1)}


@app.get("/api/feed")
@limiter.limit("60/minute")
def feed(
    request: Request,
    ecosystem: Ecosystem | None = None,
    min_score: float = Query(0, ge=0, le=1),
    limit: int = Query(50, ge=1, le=200),
    before_id: int | None = None,
) -> list[dict]:
    q, args = FEED_SQL + " WHERE s.score >= %s", list[object]([min_score])
    if ecosystem:
        q += " AND r.ecosystem = %s"
        args.append(ecosystem)
    if before_id:
        q += " AND r.id < %s"
        args.append(before_id)
    q += " ORDER BY s.scored_at DESC LIMIT %s"
    args.append(limit)
    with db.conn() as c:
        return [_row(r) for r in c.execute(q, args).fetchall()]


@app.get("/api/feed/stream")
async def feed_stream(
    request: Request, ecosystem: Ecosystem | None = None, min_score: float = Query(0, ge=0, le=1)
):
    """Server-sent events: one `scored` event per newly scored release (Postgres LISTEN/NOTIFY)."""

    async def gen():
        aconn = await psycopg.AsyncConnection.connect(settings().database_url, autocommit=True)
        try:
            await aconn.execute("LISTEN scored")
            yield "retry: 3000\n\n"
            notifies = aconn.notifies()
            while not await request.is_disconnected():
                try:
                    n = await asyncio.wait_for(anext(notifies), timeout=15)
                except TimeoutError:
                    yield ": keepalive\n\n"
                    continue
                async with aconn.cursor(row_factory=psycopg.rows.dict_row) as cur:
                    await cur.execute(FEED_SQL + " WHERE r.id = %s", (int(n.payload),))
                    r = await cur.fetchone()
                if r and r["score"] >= min_score and (not ecosystem or r["ecosystem"] == ecosystem):
                    yield f"event: scored\ndata: {json.dumps(_row(r), default=str)}\n\n"
        finally:
            await aconn.close()

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/packages/{ecosystem}/{name:path}/versions")
@limiter.limit("60/minute")
def package_history(request: Request, ecosystem: Ecosystem, name: str) -> list[dict]:
    with db.conn() as c:
        return [
            _row(r)
            for r in c.execute(
                """SELECT r.id, r.ecosystem, r.name, r.version, r.published_at, r.discovered_at, r.status, s.score, s.scored_at,
                      s.model_version, s.reasons, l.label
               FROM releases r LEFT JOIN scores s ON s.release_id = r.id LEFT JOIN labels l ON l.release_id = r.id
               WHERE r.ecosystem = %s AND r.name = %s ORDER BY r.discovered_at DESC LIMIT 100""",
                (ecosystem, name),
            ).fetchall()
        ]


@app.get("/api/packages/{ecosystem}/{name:path}/{version}")
@limiter.limit("60/minute")
def package_detail(request: Request, ecosystem: Ecosystem, name: str, version: str) -> dict:
    with db.conn() as c:
        r = c.execute(
            """SELECT r.id, r.ecosystem, r.name, r.version, r.published_at, r.discovered_at, r.status, r.error, r.metadata,
                      s.score, s.model_version, s.reasons, s.scored_at, f.features, f.snippets, l.label, l.note, l.labeled_at,
                      (SELECT array_agg(o.id) FROM osv_mal o WHERE o.ecosystem = r.ecosystem AND lower(o.name) = lower(r.name)) AS osv_ids
               FROM releases r LEFT JOIN scores s ON s.release_id = r.id LEFT JOIN features f ON f.release_id = r.id
               LEFT JOIN labels l ON l.release_id = r.id WHERE r.ecosystem = %s AND r.name = %s AND r.version = %s""",
            (ecosystem, name, version),
        ).fetchone()
    if r is None:
        raise HTTPException(404, "release not found")
    return _row(r)


@app.get("/api/search")
@limiter.limit("60/minute")
def search(
    request: Request, q: str = Query(min_length=2, max_length=214), ecosystem: Ecosystem | None = None
) -> list[dict]:
    with db.conn() as c:
        return [
            _row(r)
            for r in c.execute(
                """SELECT DISTINCT ON (r.ecosystem, r.name) r.ecosystem, r.name, r.version, s.score, similarity(r.name, %s) AS sim
               FROM releases r LEFT JOIN scores s ON s.release_id = r.id
               WHERE r.name %% %s AND (%s::text IS NULL OR r.ecosystem = %s)
               ORDER BY r.ecosystem, r.name, r.discovered_at DESC LIMIT 25""",
                (q, q, ecosystem, ecosystem),
            ).fetchall()
        ]


@app.get("/api/detections")
@limiter.limit("60/minute")
def detections(request: Request, limit: int = Query(100, le=500)) -> list[dict]:
    with db.conn() as c:
        rows = c.execute(
            FEED_SQL + """ WHERE l.label = 'malicious' ORDER BY l.labeled_at DESC LIMIT %s""", (limit,)
        ).fetchall()
        osv = {
            (o["ecosystem"], o["name"].lower()): o["id"]
            for o in c.execute(
                "SELECT ecosystem, name, id FROM osv_mal WHERE lower(name) = ANY(%s)",
                ([r["name"].lower() for r in rows],),
            ).fetchall()
        }
    out = []
    for r in rows:
        d = _row(r)
        d["registry_url"] = (
            f"https://www.npmjs.com/package/{r['name']}"
            if r["ecosystem"] == "npm"
            else f"https://pypi.org/project/{r['name']}/"
        )
        oid = osv.get((r["ecosystem"], r["name"].lower()))
        d["advisory_url"] = f"https://osv.dev/vulnerability/{oid}" if oid else None
        out.append(d)
    return out


@app.get("/api/stats")
@limiter.limit("30/minute")
def stats(request: Request) -> dict:
    thr = settings().alert_threshold
    with db.conn() as c:
        per_day = c.execute(
            """SELECT date_trunc('day', s.scored_at)::date::text AS day, count(*) AS scored,
                      count(*) FILTER (WHERE s.score >= %s) AS alerts,
                      count(*) FILTER (WHERE l.label = 'malicious') AS confirmed
               FROM scores s LEFT JOIN labels l ON l.release_id = s.release_id
               WHERE s.scored_at > now() - interval '30 days' GROUP BY 1 ORDER BY 1""",
            (thr,),
        ).fetchall()
        precision = c.execute(
            """SELECT date_trunc('week', l.labeled_at)::date::text AS week,
                      avg((l.label = 'malicious')::int) AS precision, count(*) AS reviewed
               FROM labels l JOIN scores s ON s.release_id = l.release_id WHERE s.score >= %s GROUP BY 1 ORDER BY 1""",
            (thr,),
        ).fetchall()
        latency = c.execute(
            """SELECT date_trunc('hour', s.scored_at)::text AS hour,
                      percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM s.scored_at - r.discovered_at)) AS p50,
                      percentile_cont(0.9) WITHIN GROUP (ORDER BY extract(epoch FROM s.scored_at - r.discovered_at)) AS p90,
                      count(*) AS n
               FROM scores s JOIN releases r ON r.id = s.release_id WHERE s.scored_at > now() - interval '48 hours'
               GROUP BY 1 ORDER BY 1"""
        ).fetchall()
        pending = c.execute("SELECT count(*) AS n FROM releases WHERE status = 'pending'").fetchone()["n"]
    return {
        "live": live_metrics(),
        "per_day": per_day,
        "precision_by_week": [dict(p, precision=float(p["precision"])) for p in precision],
        "latency_by_hour": [dict(x, p50=float(x["p50"]), p90=float(x["p90"])) for x in latency],
        "pending": pending,
        "alert_threshold": thr,
    }


@app.get("/api/benchmarks")
def benchmarks() -> dict:
    if not RESULTS.exists():
        raise HTTPException(404, "no eval results yet (run make eval)")
    r = json.loads(RESULTS.read_text())
    return {
        "summary": r["summary"],
        "splits": {k: v["rows"] for k, v in r["splits"].items()},
        "robustness": r["robustness"],
        "drift": r["drift"],
    }


# ---------- GitHub App ----------
class Dep(BaseModel):
    ecosystem: Ecosystem
    name: str = Field(pattern=NAME_RE)
    version: str | None = Field(default=None, max_length=128)


class ScoreRequest(BaseModel):
    deps: list[Dep] = Field(max_length=200)


@app.post("/api/score")
@limiter.limit("30/minute")
def score_deps(request: Request, body: ScoreRequest, u: Annotated[User, Depends(user)]) -> list[dict]:
    """Latest known score per dependency; unknown/unscored versions are queued for analysis."""
    out = []
    with db.conn() as c:
        for d in body.deps:
            if d.version:
                r = c.execute(
                    SCORE_SQL + " AND r.version = %s ORDER BY r.discovered_at DESC LIMIT 1",
                    (d.ecosystem, d.name, d.version),
                ).fetchone()
            else:
                r = c.execute(
                    SCORE_SQL + " ORDER BY r.discovered_at DESC LIMIT 1", (d.ecosystem, d.name)
                ).fetchone()
            out.append(
                {
                    **d.model_dump(),
                    "known": r is not None,
                    "version": r["version"] if r else d.version,
                    "score": r["score"] if r else None,
                    "reasons": (r["reasons"] or [])[:3] if r else [],
                    "label": r["label"] if r else None,
                    "status": r["status"] if r else "unknown",
                }
            )
    unknown = [o for o in out if not o["known"]]
    if unknown:
        _queue_unknown(unknown)
    return out


def _queue_unknown(unknown: list[dict]) -> None:
    """Fetch registry metadata for unseen deps and enqueue them (same path as the pollers)."""
    try:
        from pkgsentry_worker.ondemand import queue_many

        queue_many([(o["ecosystem"], o["name"], o["version"]) for o in unknown])
    except Exception as e:  # never fail the PR comment because queuing failed
        log.warning("api.queue_failed", error=str(e))


# ---------- users ----------
class WatchIn(BaseModel):
    ecosystem: Ecosystem
    name: str = Field(pattern=NAME_RE)


@app.get("/api/watchlists")
def list_watch(u: Annotated[User, Depends(user)]) -> list[dict]:
    with db.conn() as c:
        return [
            _row(r)
            for r in c.execute(
                """SELECT w.id, w.ecosystem, w.name, w.created_at,
                      (SELECT s.score FROM releases r JOIN scores s ON s.release_id = r.id
                       WHERE r.ecosystem = w.ecosystem AND r.name = w.name ORDER BY s.scored_at DESC LIMIT 1) AS latest_score
               FROM watchlists w WHERE w.user_id = %s ORDER BY w.created_at DESC""",
                (u.login,),
            ).fetchall()
        ]


@app.post("/api/watchlists", status_code=201)
def add_watch(body: WatchIn, u: Annotated[User, Depends(user)]) -> dict:
    with db.conn() as c:
        n = c.execute("SELECT count(*) AS n FROM watchlists WHERE user_id = %s", (u.login,)).fetchone()["n"]
        if n >= 500:
            raise HTTPException(400, "watchlist limit reached")
        r = c.execute(
            """INSERT INTO watchlists (user_id, email, ecosystem, name) VALUES (%s, %s, %s, %s)
               ON CONFLICT (user_id, ecosystem, name) DO UPDATE SET email = EXCLUDED.email RETURNING id""",
            (u.login, u.email, body.ecosystem, body.name),
        ).fetchone()
    return {"id": r["id"]}


@app.delete("/api/watchlists/{watch_id}", status_code=204)
def del_watch(watch_id: int, u: Annotated[User, Depends(user)]) -> None:
    with db.conn() as c:
        c.execute("DELETE FROM watchlists WHERE id = %s AND user_id = %s", (watch_id, u.login))


# ---------- admin ----------
class LabelIn(BaseModel):
    label: Literal["malicious", "benign"]
    note: str | None = Field(default=None, max_length=2000)


@app.get("/api/review-queue")
def review_queue(u: Annotated[User, Depends(admin)], limit: int = Query(50, le=200)) -> list[dict]:
    with db.conn() as c:
        return [
            _row(r)
            for r in c.execute(
                FEED_SQL
                + " WHERE l.label IS NULL AND s.score >= %s ORDER BY s.score DESC, s.scored_at DESC LIMIT %s",
                (settings().alert_threshold, limit),
            ).fetchall()
        ]


@app.post("/api/labels/{release_id}")
def label(release_id: int, body: LabelIn, u: Annotated[User, Depends(admin)]) -> dict:
    with db.conn() as c:
        if c.execute("SELECT 1 FROM releases WHERE id = %s", (release_id,)).fetchone() is None:
            raise HTTPException(404, "release not found")
        c.execute(
            """INSERT INTO labels (release_id, label, reviewer, note) VALUES (%s, %s, %s, %s)
               ON CONFLICT (release_id) DO UPDATE SET label = EXCLUDED.label, reviewer = EXCLUDED.reviewer,
               note = EXCLUDED.note, labeled_at = now()""",
            (release_id, body.label, u.login, body.note),
        )
    if body.label == "malicious":
        try:
            from pkgsentry_worker.bluesky import post_detection

            post_detection(release_id)
        except Exception as e:
            log.warning("bluesky.failed", error=str(e))
    return {"ok": True}


@app.get("/api/reports/{release_id}")
def report(release_id: int, u: Annotated[User, Depends(admin)]) -> dict:
    with db.conn() as c:
        r = c.execute(
            """SELECT r.ecosystem, r.name, r.version, s.score, s.model_version, s.reasons, f.snippets, l.label
               FROM releases r JOIN scores s ON s.release_id = r.id LEFT JOIN features f ON f.release_id = r.id
               LEFT JOIN labels l ON l.release_id = r.id WHERE r.id = %s""",
            (release_id,),
        ).fetchone()
    if r is None:
        raise HTTPException(404, "release not found")
    if r["label"] != "malicious":
        raise HTTPException(409, "reports are only drafted for human-confirmed malware")
    url = f"{settings().public_base_url}/package/{r['ecosystem']}/{r['name']}/{r['version']}"
    return drafts(r, r["reasons"] or [], r["snippets"] or [], url)
