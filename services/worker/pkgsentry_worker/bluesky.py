"""Bluesky bot: posts ONLY human-confirmed detections (called when an admin labels a release malicious)."""

from pkgsentry_core import db
from pkgsentry_core.config import settings
from pkgsentry_core.log import log


def post_detection(release_id: int) -> bool:
    s = settings()
    with db.conn() as c:
        r = c.execute(
            """SELECT r.ecosystem, r.name, r.version, s.reasons, l.label FROM releases r JOIN labels l ON l.release_id = r.id
               LEFT JOIN scores s ON s.release_id = r.id WHERE r.id = %s""",
            (release_id,),
        ).fetchone()
        if r is None or r["label"] != "malicious":
            return False  # never post anything a human has not confirmed
        fresh = c.execute(
            "INSERT INTO alerts_sent (release_id, channel) VALUES (%s, 'bluesky') ON CONFLICT DO NOTHING RETURNING 1",
            (release_id,),
        ).fetchone()
    if not fresh:
        return False
    reason = (r["reasons"] or [{"text": "malicious code"}])[0]["text"]
    url = f"{s.public_base_url}/package/{r['ecosystem']}/{r['name']}/{r['version']}"
    text = f"Confirmed malware on {r['ecosystem']}: {r['name']}@{r['version']} — {reason}. Do not install. {url}"[
        :300
    ]
    if not (s.bluesky_handle and s.bluesky_app_password):
        log.info("bluesky.mock", text=text)
        return True
    from atproto import Client

    client = Client()
    client.login(s.bluesky_handle, s.bluesky_app_password)
    client.send_post(text=text)
    log.info("bluesky.posted", release_id=release_id)
    return True
