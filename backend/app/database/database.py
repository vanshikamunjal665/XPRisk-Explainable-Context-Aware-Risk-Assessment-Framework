"""Database engine, session management and schema initialisation."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

#: The zero-setup default. ``AppSettings.database_url`` uses this constant as its
#: default, so the value is declared exactly once.
DEFAULT_SQLITE_URL = "sqlite:///./xprisk_dev.db"


class Base(DeclarativeBase):
    pass


def get_database_url() -> str:
    """The configured database URL, resolved from :class:`AppSettings`.

    This used to read ``os.environ["DATABASE_URL"]`` directly, while ``/health``
    read ``AppSettings``, which also loads ``.env``. With ``DATABASE_URL`` set
    only in ``.env``, health checked one database and storage wrote to another.
    Both now resolve the URL from the same settings object.
    """

    from backend.app.config import get_app_settings

    return get_app_settings().database_url


#: The PostgreSQL driver XPRisk pins (``psycopg2-binary`` in
#: ``backend/requirements.txt``).
POSTGRES_DRIVER = "psycopg2"


def normalize_database_url(url: str) -> str:
    """Pin a driverless PostgreSQL URL to the installed driver.

    SQLAlchemy 2.1 changed the default driver for ``postgresql://`` from
    psycopg2 to psycopg 3, which XPRisk does not install, so a plain
    ``DATABASE_URL=postgresql://...`` stopped working with ``No module named
    'psycopg'``. A URL that names its driver (``postgresql+psycopg://``) is left
    alone, as is every non-PostgreSQL URL. ``postgres://`` (the Heroku-style
    alias SQLAlchemy rejects) is accepted too.
    """

    for prefix in ("postgresql://", "postgres://"):
        if url.startswith(prefix):
            return f"postgresql+{POSTGRES_DRIVER}://" + url[len(prefix):]
    return url


def make_engine(url: str | None = None) -> Engine:
    url = normalize_database_url(url or get_database_url())
    kwargs: dict = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        # SQLite fallback for zero-setup dev/tests.
        kwargs["connect_args"] = {"check_same_thread": False}
        kwargs.pop("pool_pre_ping", None)
    else:
        # PostgreSQL target database tuning.
        kwargs.update({"pool_size": 5, "max_overflow": 10})
    return create_engine(url, **kwargs)


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


@contextmanager
def session_scope(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    """Transactional scope: commit on success, rollback on error, always close."""
    session = session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
