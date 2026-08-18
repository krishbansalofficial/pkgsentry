from contextlib import contextmanager
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from .config import settings

_pool: ConnectionPool | None = None


def pool() -> ConnectionPool:
    global _pool
    if _pool is None:
        _pool = ConnectionPool(
            settings().database_url, min_size=1, max_size=10, kwargs={"row_factory": dict_row}, open=True
        )
    return _pool


@contextmanager
def conn():
    with pool().connection() as c:
        yield c


def migrate(url: str | None = None) -> None:
    sql = (Path(__file__).parent / "schema.sql").read_text()
    with psycopg.connect(url or settings().database_url, autocommit=True) as c:
        c.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
        c.execute(sql)


def kv_get(key: str, default: str | None = None) -> str | None:
    with conn() as c:
        row = c.execute("SELECT value FROM kv WHERE key = %s", (key,)).fetchone()
    return row["value"] if row else default


def kv_set(key: str, value: str) -> None:
    with conn() as c:
        c.execute(
            "INSERT INTO kv (key, value) VALUES (%s, %s) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            (key, value),
        )


def upsert_release(
    ecosystem: str, name: str, version: str, published_at, metadata: dict, tarball_url: str | None
) -> tuple[int, bool]:
    """Returns (release_id, is_new). Idempotent on (ecosystem, name, version)."""
    from psycopg.types.json import Jsonb

    with conn() as c:
        row = c.execute(
            """INSERT INTO releases (ecosystem, name, version, published_at, metadata, tarball_url)
               VALUES (%s, %s, %s, %s, %s, %s)
               ON CONFLICT (ecosystem, name, version) DO NOTHING RETURNING id""",
            (ecosystem, name, version, published_at, Jsonb(metadata), tarball_url),
        ).fetchone()
        if row:
            return row["id"], True
        row = c.execute(
            "SELECT id FROM releases WHERE ecosystem=%s AND name=%s AND version=%s",
            (ecosystem, name, version),
        ).fetchone()
        return row["id"], False
