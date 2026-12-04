"""Alembic environment for XPRisk (Sprint 3, B2).

Resolves the target database, then runs the migrations online. There is no
offline (SQL script) mode: XPRisk has two supported dialects and the migrations
use batch operations on SQLite, which need a live connection to inspect.

URL resolution, first match wins:

1. a connection handed in by :mod:`backend.app.database.migrations`
   (``config.attributes["connection"]``), which is how the application and the
   test suite run migrations;
2. ``-x url=...`` on the alembic command line;
3. ``sqlalchemy.url`` set programmatically on the config;
4. :func:`backend.app.database.database.get_database_url`, i.e. ``DATABASE_URL``,
   then ``.env``, then the SQLite default: the same URL the API writes to.

``render_as_batch`` is enabled on SQLite, whose ``ALTER TABLE`` cannot drop or
alter a column; Alembic recreates the table in a transaction instead. PostgreSQL
uses plain ``ALTER TABLE``.
"""

from __future__ import annotations

from logging.config import fileConfig

from alembic import context

from backend.app.database.database import Base, get_database_url, make_engine
from backend.app.models import models  # noqa: F401 - registers the tables on Base

config = context.config

# Only configure logging for the alembic CLI. When the application or the tests
# run migrations, reconfiguring the root logger would clobber theirs.
if config.config_file_name is not None and config.attributes.get("configure_logger", True):
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def _url() -> str:
    x_args = context.get_x_argument(as_dictionary=True)
    return x_args.get("url") or config.get_main_option("sqlalchemy.url") or get_database_url()


def _run(connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        render_as_batch=connection.dialect.name == "sqlite",
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connection = config.attributes.get("connection")
    if connection is not None:
        _run(connection)
        return

    engine = make_engine(_url())
    try:
        with engine.connect() as conn:
            _run(conn)
            conn.commit()
    finally:
        engine.dispose()


if context.is_offline_mode():
    raise SystemExit(
        "XPRisk migrations run online only; offline --sql mode is not supported."
    )

run_migrations_online()
