"""Sync OSV malicious-package (MAL-*) records for npm and PyPI into osv_mal.

Used for: excluding known malware from the benign corpus, the OOD eval set, and live
time-to-detection / coverage metrics.
"""

import io
import json
import zipfile
from datetime import datetime

import httpx

from pkgsentry_core import db
from pkgsentry_core.log import log

BULK = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
ECOS = {"npm": "npm", "PyPI": "pypi"}


def parse(record: dict) -> list[tuple]:
    rows = []
    for aff in record.get("affected") or []:
        pkg = aff.get("package") or {}
        eco = ECOS.get(pkg.get("ecosystem") or "")
        if not eco:
            continue
        rows.append(
            (
                record["id"],
                eco,
                pkg["name"],
                aff.get("versions") or [],
                datetime.fromisoformat(record["published"].replace("Z", "+00:00")),
            )
        )
    return rows


def sync() -> int:
    n = 0
    for osv_eco in ECOS:
        r = httpx.get(BULK.format(eco=osv_eco), timeout=300, follow_redirects=True)
        r.raise_for_status()
        rows = []
        with zipfile.ZipFile(io.BytesIO(r.content)) as zf:  # JSON advisories from OSV; parsed, never executed
            for name in zf.namelist():
                if name.startswith("MAL-"):
                    rows += parse(json.loads(zf.read(name)))
        with db.conn() as c, c.cursor() as cur:
            cur.executemany(
                """INSERT INTO osv_mal (id, ecosystem, name, versions, published_at) VALUES (%s, %s, %s, %s, %s)
                   ON CONFLICT (id) DO UPDATE SET versions = EXCLUDED.versions""",
                rows,
            )
        n += len(rows)
        log.info("osv.synced", ecosystem=osv_eco, records=len(rows))
    return n


if __name__ == "__main__":
    print(sync())
