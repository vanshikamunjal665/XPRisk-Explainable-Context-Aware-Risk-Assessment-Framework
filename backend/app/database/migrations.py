"""Run the Alembic migrations from Python (Sprint 3, B2).

The schema is owned by the revisions in ``backend/alembic/versions``.
``Base.metadata.create_all`` is no longer how a database is created: it cannot
alter an existing table, so a database created by an older version would never
receive a new column. Use:

* ``python -m backend.app.database.init_db`` (calls :func:`upgrade_database`), or
* ``alembic -c backend/alembic.ini upgrade head``.

Adopting a pre-Alembic database
-------------------------------
Databases created before Sprint 3 (by ``init_db``'s old ``create_all``, by
the dashboard, or by hand) have the three tables but no ``alembic_version``.
Running ``upgrade head`` on one would try to create tables that already exist.
:func:`upgrade_database` detects that case, checks the existing columns against
a known revision, stamps the database at that revision, and then upgrades it.
Rows are never copied, rewritten or deleted.

If the existing tables match no known revision, it refuses rather than
guessing, because stamping the wrong revision would make a later migration fail
halfway or, worse, succeed against the wrong schema.
"""

from __future__ import annotations

import logging
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect
from sqlalchemy.engine import Connection

from backend.app.database.database import get_database_url, make_engine

__all__ = [
    "ALEMBIC_INI",
    "BASELINE_REVISION",
    "SchemaMismatchError",
    "alembic_config",
    "current_revision",
    "head_revision",
    "upgrade_database",
]

logger = logging.getLogger(__name__)

#: ``backend/alembic.ini``.
ALEMBIC_INI = Path(__file__).resolve().parents[2] / "alembic.ini"

#: The revision that reproduces the pre-Alembic ``create_all`` schema.
BASELINE_REVISION = "0001"

#: Tables owned by the migrations.
_TABLES = ("deployments", "findings", "risk_factors")
_JOB_TABLE = "github_assessment_jobs"

#: Columns per table at each revision, used only to recognise a database that
#: has tables but no ``alembic_version``. A test checks this against the
#: revisions themselves, so it cannot drift silently.
KNOWN_SCHEMAS: dict[str, dict[str, frozenset[str]]] = {
    "0001": {
        "deployments": frozenset(
            {"id", "commit_id", "branch", "environment", "internet_exposed", "timestamp", "risk_score", "decision"}
        ),
        "findings": frozenset(
            {"id", "deployment_id", "tool", "category", "severity", "finding_id", "resource", "file", "line",
             "description", "metadata"}
        ),
        "risk_factors": frozenset({"id", "deployment_id", "factor_name", "factor_value", "contribution"}),
    },
}
KNOWN_SCHEMAS["0002"] = {
    "deployments": KNOWN_SCHEMAS["0001"]["deployments"]
    | {
        "record_version", "exposure", "change_status", "score_decision", "risk_score_unrounded", "base_score",
        "total_raw", "finding_count", "risk_settings", "score_snapshot", "coverage", "scanner_statuses",
        "scanner_errors", "finding_id_scheme",
    },
    "findings": KNOWN_SCHEMAS["0001"]["findings"] | {"finding_uid", "commit_id", "detected_at"},
    "risk_factors": KNOWN_SCHEMAS["0001"]["risk_factors"] | {"finding_uid", "position"},
}
KNOWN_SCHEMAS["0003"] = {
    **KNOWN_SCHEMAS["0002"],
    "deployments": KNOWN_SCHEMAS["0002"]["deployments"] | {"assessment_source", "data_origins"},
}
#: 0004 adds indexes only, so its columns equal 0003's. Adoption matches columns
#: and takes the first match (0003); 0004 then creates only the indexes missing.
KNOWN_SCHEMAS["0004"] = dict(KNOWN_SCHEMAS["0003"])
KNOWN_SCHEMAS["0005"] = {
    **KNOWN_SCHEMAS["0004"],
    "deployments": KNOWN_SCHEMAS["0004"]["deployments"] | {"project"},
}
# 0006 adds a job table; the legacy-adoption check concerns only the original
# XPRisk tables, so its column contract remains unchanged.
KNOWN_SCHEMAS["0006"] = dict(KNOWN_SCHEMAS["0005"])
# 0007 adds repository_scan/scan_ref/requested_scanners to github_assessment_jobs only (tracked separately).
KNOWN_SCHEMAS["0007"] = dict(KNOWN_SCHEMAS["0006"])


class SchemaMismatchError(RuntimeError):
    """The database has XPRisk tables that match no known revision."""


def alembic_config(url: str | None = None) -> Config:
    """An Alembic ``Config`` pointing at ``backend/alembic``.

    ``url`` is set as ``sqlalchemy.url`` only in memory; it is never written to
    a file. Logging configuration from ``alembic.ini`` is not applied, so calling
    this from the application or a test leaves their loggers alone.
    """

    config = Config(str(ALEMBIC_INI))
    config.attributes["configure_logger"] = False
    if url:
        # ConfigParser interpolation treats '%' specially; URL-encoded passwords
        # contain it.
        config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return config


def head_revision() -> str:
    head = ScriptDirectory.from_config(alembic_config()).get_current_head()
    if head is None:  # pragma: no cover - the repository always ships revisions
        raise RuntimeError("no Alembic revisions found")
    return head


def _revision_on(connection: Connection) -> str | None:
    return MigrationContext.configure(connection).get_current_revision()


def current_revision(url: str | None = None) -> str | None:
    """The revision a database is at, or ``None`` if Alembic has never run."""

    engine = make_engine(url or get_database_url())
    try:
        with engine.connect() as connection:
            return _revision_on(connection)
    finally:
        engine.dispose()


def _detect_unversioned_revision(connection: Connection) -> str | None:
    """Which revision an un-versioned database matches, or ``None`` if empty."""

    inspector = inspect(connection)
    present = set(inspector.get_table_names())
    ours = present.intersection(_TABLES)
    if not ours:
        return None
    if ours != set(_TABLES):
        raise SchemaMismatchError(
            f"database has only some XPRisk tables ({sorted(ours)}); refusing to guess a revision"
        )
    columns = {table: frozenset(c["name"] for c in inspector.get_columns(table)) for table in _TABLES}
    job_table_present = _JOB_TABLE in present
    for revision, schema in KNOWN_SCHEMAS.items():
        if columns == schema:
            if revision == "0005" and job_table_present:
                return "0006"
            return revision
    differences = {
        table: {
            "missing": sorted(KNOWN_SCHEMAS[BASELINE_REVISION][table] - columns[table]),
            "unexpected": sorted(columns[table] - KNOWN_SCHEMAS[BASELINE_REVISION][table]),
        }
        for table in _TABLES
    }
    raise SchemaMismatchError(
        "existing XPRisk tables match no known schema revision; compared with the "
        f"{BASELINE_REVISION} baseline: {differences}"
    )


def upgrade_database(url: str | None = None, revision: str = "head") -> str:
    """Bring a database to ``revision`` (default: the latest) and return it.

    Safe to run repeatedly. An empty database is created from scratch; a
    versioned database is upgraded; a pre-Alembic database is first stamped at
    the revision its columns match (see the module docstring).

    The URL defaults to the application's ``DATABASE_URL``.
    """

    url = url or get_database_url()
    config = alembic_config(url)
    engine = make_engine(url)
    try:
        with engine.begin() as connection:
            if _revision_on(connection) is None:
                adopted = _detect_unversioned_revision(connection)
                if adopted is not None:
                    logger.info("adopting pre-Alembic database at revision %s", adopted)
                    config.attributes["connection"] = connection
                    command.stamp(config, adopted)
        with engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, revision)
            return _revision_on(connection) or ""
    finally:
        engine.dispose()
