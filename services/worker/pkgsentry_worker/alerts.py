"""Watchlist email alerts via Resend (logged mock when RESEND_API_KEY is unset)."""

import html

import httpx

from pkgsentry_core import db
from pkgsentry_core.config import settings
from pkgsentry_core.log import log


def send_email(to: str, subject: str, body_html: str) -> bool:
    s = settings()
    if not s.resend_api_key:
        log.info("email.mock", to=to, subject=subject)
        return True
    r = httpx.post(
        "https://api.resend.com/emails",
        headers={"Authorization": f"Bearer {s.resend_api_key}"},
        json={"from": s.alert_from_email, "to": [to], "subject": subject, "html": body_html},
        timeout=20,
    )
    if r.status_code >= 300:
        log.warning("email.failed", status=r.status_code, body=r.text[:300])
    return r.status_code < 300


def notify_watchers(release_id: int) -> int:
    with db.conn() as c:
        rel = c.execute(
            """SELECT r.ecosystem, r.name, r.version, s.score, s.reasons FROM releases r JOIN scores s ON s.release_id = r.id
               WHERE r.id = %s""",
            (release_id,),
        ).fetchone()
        if rel is None:
            return 0
        watchers = c.execute(
            "SELECT DISTINCT email FROM watchlists WHERE ecosystem = %s AND name = %s AND email IS NOT NULL",
            (rel["ecosystem"], rel["name"]),
        ).fetchall()
    sent = 0
    url = f"{settings().public_base_url}/package/{rel['ecosystem']}/{rel['name']}/{rel['version']}"
    reasons = "".join(f"<li>{html.escape(r['text'])}</li>" for r in (rel["reasons"] or [])[:5])
    body = (
        f"<p><b>{html.escape(rel['name'])}@{html.escape(rel['version'])}</b> ({rel['ecosystem']}) scored "
        f'<b>{rel["score"]:.2f}</b> malware risk.</p><ul>{reasons}</ul><p><a href="{html.escape(url)}">Details</a></p>'
    )
    for w in watchers:
        channel = f"email:{w['email']}"
        with db.conn() as c:
            fresh = c.execute(
                "INSERT INTO alerts_sent (release_id, channel) VALUES (%s, %s) ON CONFLICT DO NOTHING RETURNING 1",
                (release_id, channel),
            ).fetchone()
        if fresh and send_email(w["email"], f"[PkgSentry] {rel['name']}@{rel['version']} flagged", body):
            sent += 1
    return sent
