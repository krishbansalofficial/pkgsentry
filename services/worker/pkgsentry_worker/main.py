"""pkgsentry-worker poll | work | migrate"""

import asyncio
import sys

from pkgsentry_core import db
from pkgsentry_core.config import settings
from pkgsentry_core.log import init_sentry, setup_logging


async def poll() -> None:
    from . import npm, pypi
    from .http import client
    from .tasks import app, enqueue

    with app.open():  # sync open: pollers call the sync defer() path
        async with client() as c:
            await asyncio.gather(npm.poll_forever(c, enqueue), pypi.poll_forever(c, enqueue))


def main() -> None:
    if sys.platform == "win32":  # psycopg async cannot use the Proactor loop
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    setup_logging()
    init_sentry(settings().sentry_dsn)
    settings().assert_production_safe()
    cmd = sys.argv[1] if len(sys.argv) > 1 else "poll"
    if cmd == "migrate":
        db.migrate()
        from pkgsentry_core.storage import ensure_bucket

        from .tasks import app

        with app.open():
            app.schema_manager.apply_schema()
        ensure_bucket()
    elif cmd == "poll":
        asyncio.run(poll())
    elif cmd == "work":
        from .tasks import app

        concurrency = int(sys.argv[2]) if len(sys.argv) > 2 else 4
        with app.open():
            app.run_worker(concurrency=concurrency)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
