"""Create or upgrade the schema: ``python -m backend.app.database.init_db``.

Runs the Alembic migrations (Sprint 3, B2). Before Sprint 3 this called
``Base.metadata.create_all``, which creates missing tables but never alters an
existing one, so a database created by an older version silently kept an old
schema. A database created that way is adopted and upgraded in place; see
:mod:`backend.app.database.migrations`.

Idempotent. No seed data, no scanner execution.
"""

from __future__ import annotations

import sys

from sqlalchemy import text

from backend.app.database.database import get_database_url, make_engine
from backend.app.database.migrations import upgrade_database


def init_db(url: str | None = None) -> int:
    url = url or get_database_url()
    try:
        engine = make_engine(url)
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        finally:
            engine.dispose()
        revision = upgrade_database(url)
    except Exception as exc:  # noqa: BLE001 - report and fail clearly
        print(f"ERROR: database initialization failed: {exc.__class__.__name__}: {exc}", file=sys.stderr)
        return 1
    print(f"OK: schema at Alembic revision {revision}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(init_db())
