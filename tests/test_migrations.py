"""Alembic migrations (Sprint 3, B2).

Every test runs against SQLite and, when ``XPRISK_TEST_POSTGRES_URL`` is set,
against a fresh PostgreSQL database (see ``tests/conftest.py``).

What is proven here:

* ``upgrade head`` builds the schema from nothing, and ``downgrade base`` removes
  it, on both dialects.
* The migrated schema is exactly what the ORM models declare. Alembic's own
  autogenerate comparison must find **no** difference, so ``create_all`` (used
  by a few older unit tests for speed) and the migrations cannot drift apart.
* A database created by the pre-Alembic ``create_all``, with rows in it, is
  adopted and upgraded in place without losing or altering a row.
* The ``alembic`` command line works with the shipped ``backend/alembic.ini``.
"""

from __future__ import annotations

import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    inspect,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB

from backend.app.database.database import (
    Base,
    POSTGRES_DRIVER,
    make_engine,
    make_session_factory,
    normalize_database_url,
)
from backend.app.database.init_db import init_db
from backend.app.database.migrations import (
    BASELINE_REVISION,
    KNOWN_SCHEMAS,
    SchemaMismatchError,
    alembic_config,
    current_revision,
    head_revision,
    upgrade_database,
)
from backend.app.models import models  # noqa: F401 - register tables
from backend.app.services.storage_service import IncompleteAssessmentRecord, StorageService

REPO_ROOT = Path(__file__).resolve().parent.parent
TABLES = ("deployments", "findings", "risk_factors")
#: The latest revision. Every revision must also be listed in KNOWN_SCHEMAS.
HEAD = "0005"


def _columns(url: str) -> dict[str, frozenset[str]]:
    engine = make_engine(url)
    try:
        inspector = inspect(engine)
        return {t: frozenset(c["name"] for c in inspector.get_columns(t)) for t in TABLES}
    finally:
        engine.dispose()


def _tables(url: str) -> set[str]:
    engine = make_engine(url)
    try:
        return set(inspect(engine).get_table_names())
    finally:
        engine.dispose()


# -- the legacy (pre-Alembic) schema, copied from the Phase 7-13 models ---------


def _legacy_metadata() -> MetaData:
    """The schema ``create_all`` produced before Sprint 3, column for column."""

    json_type = JSON().with_variant(JSONB(), "postgresql")
    md = MetaData()
    Table(
        "deployments", md,
        Column("id", Integer, primary_key=True, autoincrement=True),
        Column("commit_id", String(255), nullable=True, index=True),
        Column("branch", String(255), nullable=False),
        Column("environment", String(64), nullable=False),
        Column("internet_exposed", Boolean, nullable=False),
        Column("timestamp", DateTime(timezone=True), nullable=False),
        Column("risk_score", Float, nullable=True),
        Column("decision", String(32), nullable=True),
    )
    Table(
        "findings", md,
        Column("id", Integer, primary_key=True, autoincrement=True),
        Column("deployment_id", Integer, ForeignKey("deployments.id", ondelete="CASCADE"), nullable=False,
               index=True),
        Column("tool", String(32), nullable=False, index=True),
        Column("category", String(32), nullable=False, index=True),
        Column("severity", String(16), nullable=False, index=True),
        Column("finding_id", String(255), nullable=True),
        Column("resource", Text, nullable=True),
        Column("file", Text, nullable=True),
        Column("line", Integer, nullable=True),
        Column("description", Text, nullable=True),
        Column("metadata", json_type, nullable=False),
    )
    Table(
        "risk_factors", md,
        Column("id", Integer, primary_key=True, autoincrement=True),
        Column("deployment_id", Integer, ForeignKey("deployments.id", ondelete="CASCADE"), nullable=False,
               index=True),
        Column("factor_name", String(128), nullable=False),
        Column("factor_value", json_type, nullable=True),
        Column("contribution", Float, nullable=False),
    )
    return md


LEGACY_TIME = datetime(2026, 5, 1, 9, 30, tzinfo=timezone.utc)


def _create_legacy_database(url: str) -> None:
    """A pre-Alembic database holding two scored deployments.

    Ids are left to the database, as the application always did, so the
    PostgreSQL sequence is in the state a real legacy database would be in.
    """

    engine = make_engine(url)
    md = _legacy_metadata()
    md.create_all(engine)
    with engine.begin() as conn:
        conn.execute(md.tables["deployments"].insert(), [
            {"commit_id": "c0ffee", "branch": "main", "environment": "production",
             "internet_exposed": True, "timestamp": LEGACY_TIME, "risk_score": 87.5, "decision": "BLOCK"},
            {"commit_id": None, "branch": "dev", "environment": "development",
             "internet_exposed": False, "timestamp": LEGACY_TIME, "risk_score": 12.25, "decision": "SAFE"},
        ])
        conn.execute(md.tables["findings"].insert(), [
            {"deployment_id": 1, "tool": "TRIVY", "category": "CONTAINER", "severity": "HIGH",
             "finding_id": "CVE-1", "resource": "img", "file": None, "line": None, "description": "d",
             "metadata": {"trivy": {"package": "openssl"}}},
            {"deployment_id": 1, "tool": "GITLEAKS", "category": "SECRET", "severity": "CRITICAL",
             "finding_id": "private-key", "resource": "k.pem", "file": "k.pem", "line": 1,
             "description": "key", "metadata": {}},
        ])
        conn.execute(md.tables["risk_factors"].insert(), [
            {"deployment_id": 1, "factor_name": "CVE-1", "factor_value": {"tool": "TRIVY"}, "contribution": 8.4},
        ])
    engine.dispose()


def _snapshot_rows(url: str) -> dict[str, list[tuple]]:
    """Every pre-existing column of every row, for before/after comparison."""

    engine = make_engine(url)
    out: dict[str, list[tuple]] = {}
    try:
        with engine.connect() as conn:
            for table, columns in KNOWN_SCHEMAS[BASELINE_REVISION].items():
                cols = ", ".join(f'"{c}"' for c in sorted(columns))
                rows = conn.execute(text(f"SELECT {cols} FROM {table} ORDER BY id")).all()
                out[table] = [tuple(r) for r in rows]
    finally:
        engine.dispose()
    return out


# -- upgrade / downgrade -----------------------------------------------------------


@pytest.mark.integration
def test_upgrade_builds_the_schema_from_nothing(database_url):
    assert current_revision(database_url) is None

    assert upgrade_database(database_url) == head_revision() == HEAD

    assert current_revision(database_url) == HEAD
    assert set(TABLES) <= _tables(database_url)
    assert _columns(database_url) == KNOWN_SCHEMAS[HEAD]


@pytest.mark.unit
def test_known_schemas_cover_every_revision():
    from alembic.script import ScriptDirectory

    revisions = {r.revision for r in ScriptDirectory.from_config(alembic_config()).walk_revisions()}
    assert revisions == set(KNOWN_SCHEMAS)
    assert head_revision() == HEAD


@pytest.mark.integration
def test_upgrade_is_idempotent(database_url):
    upgrade_database(database_url)
    upgrade_database(database_url)
    assert current_revision(database_url) == head_revision()


@pytest.mark.integration
@pytest.mark.parametrize("revision", sorted(KNOWN_SCHEMAS))
def test_each_revision_matches_its_recorded_schema(database_url, revision):
    """``KNOWN_SCHEMAS`` drives legacy adoption, so it must match the revisions."""

    upgrade_database(database_url, revision=revision)
    assert _columns(database_url) == KNOWN_SCHEMAS[revision]


@pytest.mark.integration
def test_downgrade_to_base_and_back(database_url):
    from alembic import command

    upgrade_database(database_url)

    command.downgrade(alembic_config(database_url), "0001")
    assert current_revision(database_url) == "0001"
    assert _columns(database_url) == KNOWN_SCHEMAS["0001"]

    command.downgrade(alembic_config(database_url), "base")
    assert current_revision(database_url) is None
    assert not set(TABLES) & _tables(database_url)

    upgrade_database(database_url)
    assert _columns(database_url) == KNOWN_SCHEMAS[HEAD]


@pytest.mark.integration
def test_the_migrated_schema_matches_the_orm_models(database_url):
    """Alembic autogenerate must see nothing to do: models == migrations."""

    upgrade_database(database_url)
    engine = make_engine(database_url)
    try:
        with engine.connect() as conn:
            context = MigrationContext.configure(conn, opts={"compare_type": True})
            diff = compare_metadata(context, Base.metadata)
    finally:
        engine.dispose()
    assert diff == []


@pytest.mark.integration
def test_upgrade_does_not_use_create_all(monkeypatch, database_url):
    def forbidden(*args, **kwargs):
        raise AssertionError("migrations must not fall back to create_all")

    monkeypatch.setattr(Base.metadata, "create_all", forbidden)
    upgrade_database(database_url)
    assert current_revision(database_url) == head_revision()


# -- adopting an existing pre-Alembic database ----------------------------------------


@pytest.mark.integration
def test_a_legacy_database_is_adopted_and_upgraded_without_data_loss(database_url):
    _create_legacy_database(database_url)
    before = _snapshot_rows(database_url)
    assert current_revision(database_url) is None

    assert upgrade_database(database_url) == head_revision()

    assert _snapshot_rows(database_url) == before
    assert _columns(database_url) == KNOWN_SCHEMAS[HEAD]

    engine = make_engine(database_url)
    storage = StorageService(make_session_factory(engine))
    try:
        legacy = storage.get_deployment(1)
        assert legacy.risk_score == 87.5 and legacy.decision == "BLOCK"
        assert legacy.record_version is None and legacy.exposure is None
        assert [f.finding_uid for f in legacy.findings] == [None, None]
        assert storage.get_findings_for_deployment(1)[0].metadata_ == {"trivy": {"package": "openssl"}}
        with pytest.raises(IncompleteAssessmentRecord):
            storage.load_assessment(1)
        assert [d.id for d in storage.list_deployments()] == [2, 1]
    finally:
        engine.dispose()


@pytest.mark.integration
def test_new_assessments_can_be_written_after_adoption(database_url):
    from risk_engine.coverage import evaluate_coverage
    from risk_engine.engine import RiskEngine

    _create_legacy_database(database_url)
    upgrade_database(database_url)

    engine = make_engine(database_url)
    storage = StorageService(make_session_factory(engine))
    try:
        risk = RiskEngine()
        assessment = risk.assess([], risk.context_model.build(
            environment="staging", exposure="internal", change_status="existing"))
        deployment = storage.save_assessment(
            assessment=assessment, findings=[], coverage=evaluate_coverage({"gitleaks": "NO_FINDINGS"}),
            statuses={"gitleaks": "NO_FINDINGS"},
        )
        assert deployment.id == 3, "the sequence must continue after the adopted rows"
        assert storage.load_assessment(3).decision == "SAFE"
    finally:
        engine.dispose()


@pytest.mark.integration
def test_init_db_adopts_and_upgrades_a_legacy_database(database_url, capsys):
    _create_legacy_database(database_url)
    assert init_db(database_url) == 0
    assert f"revision {HEAD}" in capsys.readouterr().out
    assert current_revision(database_url) == HEAD


@pytest.mark.integration
def test_an_unversioned_database_already_at_head_is_stamped_not_altered(database_url):
    engine = make_engine(database_url)
    Base.metadata.create_all(engine)
    engine.dispose()

    assert upgrade_database(database_url) == head_revision()
    assert _columns(database_url) == KNOWN_SCHEMAS[HEAD]


@pytest.mark.integration
def test_an_unrecognised_schema_is_refused(database_url):
    _create_legacy_database(database_url)
    engine = make_engine(database_url)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE deployments ADD COLUMN surprise INTEGER"))
    engine.dispose()

    with pytest.raises(SchemaMismatchError, match="surprise"):
        upgrade_database(database_url)
    assert current_revision(database_url) is None


@pytest.mark.integration
def test_a_partial_set_of_tables_is_refused(database_url):
    engine = make_engine(database_url)
    _legacy_metadata().tables["deployments"].create(engine)
    engine.dispose()

    with pytest.raises(SchemaMismatchError, match="only some"):
        upgrade_database(database_url)


# -- the command line ----------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.slow
def test_the_alembic_cli_upgrades_and_reports_head(database_url):
    def alembic(*args: str) -> str:
        result = subprocess.run(
            [sys.executable, "-m", "alembic", "-c", "backend/alembic.ini", "-x", f"url={database_url}", *args],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=120,
        )
        assert result.returncode == 0, result.stderr
        return result.stdout + result.stderr

    alembic("upgrade", "head")
    assert f"{HEAD} (head)" in alembic("current")
    assert current_revision(database_url) == HEAD


@pytest.mark.unit
def test_the_ini_file_holds_no_database_url():
    ini = (REPO_ROOT / "backend" / "alembic.ini").read_text(encoding="utf-8")
    assert not any(line.strip().startswith("sqlalchemy.url") for line in ini.splitlines())


# -- PostgreSQL driver selection ------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("postgresql://u:p@h/db", f"postgresql+{POSTGRES_DRIVER}://u:p@h/db"),
        ("postgres://u:p@h/db", f"postgresql+{POSTGRES_DRIVER}://u:p@h/db"),
        ("postgresql+psycopg://u:p@h/db", "postgresql+psycopg://u:p@h/db"),
        ("sqlite:///./x.db", "sqlite:///./x.db"),
    ],
)
def test_driverless_postgres_urls_use_the_pinned_driver(url, expected):
    assert normalize_database_url(url) == expected


@pytest.mark.integration
def test_make_engine_selects_psycopg2_for_a_plain_postgres_url():
    """SQLAlchemy 2.1 defaults ``postgresql://`` to psycopg 3, which is not installed."""

    engine = make_engine("postgresql://user:pw@127.0.0.1:1/xprisk")
    assert engine.dialect.driver == "psycopg2"
    engine.dispose()


@pytest.mark.integration
@pytest.mark.slow
# A failure inside the database fixture is reported as a setup "error"; either
# way pytest exits 1 and the job fails.
@pytest.mark.parametrize("required, outcome", [("1", "error"), ("", "skipped")])
def test_a_missing_postgresql_url_skips_locally_and_fails_when_required(tmp_path, required, outcome):
    """CI sets ``XPRISK_REQUIRE_POSTGRES_TESTS=1``: there, no URL must never read as a green, skipped run."""

    import os

    env = {k: v for k, v in os.environ.items() if k not in ("XPRISK_TEST_POSTGRES_URL", "XPRISK_REQUIRE_POSTGRES_TESTS")}
    if required:
        env["XPRISK_REQUIRE_POSTGRES_TESTS"] = required
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q", "-rfs", "--basetemp", str(tmp_path / "inner"),
         "tests/test_migrations.py::test_upgrade_is_idempotent[postgresql]"],
        capture_output=True, text=True, cwd=str(Path(__file__).resolve().parent.parent), env=env, timeout=300,
    )
    output = result.stdout + result.stderr
    assert f"1 {outcome}" in output, output[-2000:]
    if required:
        assert result.returncode == 1 and "the PostgreSQL cases must run" in output
    else:
        assert result.returncode == 0 and "PostgreSQL not configured" in output


# -- 0004: read-side indexes -----------------------------------------------------------------

SEARCH_INDEXES = {
    "deployments": {"ix_deployments_timestamp", "ix_deployments_branch", "ix_deployments_environment"},
    "findings": {"ix_findings_finding_id"},
}


def _index_names(url: str) -> dict[str, set[str]]:
    engine = make_engine(url)
    try:
        inspector = inspect(engine)
        return {t: {ix["name"] for ix in inspector.get_indexes(t)} for t in SEARCH_INDEXES}
    finally:
        engine.dispose()


@pytest.mark.integration
def test_0004_adds_the_search_indexes_and_keeps_every_row(database_url):
    from alembic import command

    upgrade_database(database_url, revision="0003")
    assert all(not (SEARCH_INDEXES[t] & names) for t, names in _index_names(database_url).items())

    # Raw SQL: the ORM describes head, which has columns 0003 lacks.
    engine = make_engine(database_url)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO deployments (branch, environment, internet_exposed, timestamp, risk_score, "
                          "decision) VALUES ('main', 'production', false, :ts, 42.0, 'WARNING')"),
                     {"ts": datetime(2026, 1, 1, tzinfo=timezone.utc)})
        dep_id = conn.execute(text("SELECT max(id) FROM deployments")).scalar()
        conn.execute(text("INSERT INTO findings (deployment_id, tool, category, severity, finding_id, metadata) "
                          "VALUES (:d, 'GITLEAKS', 'SECRET', 'HIGH', 'generic-api-key', '{}')"), {"d": dep_id})
    engine.dispose()

    assert upgrade_database(database_url, revision="0004") == "0004"
    for table, names in _index_names(database_url).items():
        assert SEARCH_INDEXES[table] <= names, table

    engine = make_engine(database_url)
    with engine.connect() as conn:
        row = conn.execute(text("SELECT d.risk_score, f.finding_id FROM findings f JOIN deployments d "
                                "ON d.id = f.deployment_id WHERE f.finding_id = 'generic-api-key'")).one()
    engine.dispose()
    assert tuple(row) == (42.0, "generic-api-key")

    command.downgrade(alembic_config(database_url), "0003")
    assert all(not (SEARCH_INDEXES[t] & names) for t, names in _index_names(database_url).items())
    assert _columns(database_url) == KNOWN_SCHEMAS["0003"]
    assert upgrade_database(database_url) == HEAD


LIFECYCLE_TABLES = {"assessment_comparisons", "finding_lifecycle_events", "finding_histories"}


@pytest.mark.integration
def test_0005_adds_lifecycle_tables_and_preserves_existing_history(database_url):
    """Upgrading from 0004 keeps every assessment unchanged; old rows have no
    project, so they are never compared (UNKNOWN), and downgrading drops only
    the derived tables."""

    from alembic import command
    from sqlalchemy import inspect

    from backend.app.services.history_service import NOT_COMPARABLE, HistoryService

    upgrade_database(database_url, revision="0004")
    engine = make_engine(database_url)
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO deployments (branch, environment, internet_exposed, timestamp, risk_score, decision, "
            "record_version, coverage, scanner_statuses, data_origins, assessment_source, finding_id_scheme) "
            "VALUES ('main', 'production', false, :ts, 42.0, 'WARNING', 1, :cov, :st, :org, 'evaluate', 'v2')"),
            {"ts": datetime(2026, 1, 1, tzinfo=timezone.utc), "cov": '{"level": "FULL"}',
             "st": '{"gitleaks": "SUCCESS"}', "org": '{"gitleaks": "REAL"}'})
        dep_id = conn.execute(text("SELECT max(id) FROM deployments")).scalar()
        conn.execute(text("INSERT INTO findings (deployment_id, tool, category, severity, finding_id, metadata, "
                          "finding_uid) VALUES (:d, 'GITLEAKS', 'SECRET', 'HIGH', 'r', '{}', 'uid-1')"), {"d": dep_id})
        before = [tuple(r) for r in conn.execute(text("SELECT * FROM deployments ORDER BY id"))]
    engine.dispose()

    assert upgrade_database(database_url) == HEAD
    engine = make_engine(database_url)
    tables = set(inspect(engine).get_table_names())
    assert LIFECYCLE_TABLES <= tables
    with engine.connect() as conn:
        after = [tuple(r) for r in conn.execute(text(
            "SELECT * FROM deployments ORDER BY id"))]
        assert conn.execute(text("SELECT project FROM deployments")).scalar() is None
    assert len(after) == len(before) == 1
    assert after[0][:-1] == before[0] and after[0][-1] is None  # project is appended, NULL

    storage = StorageService(make_session_factory(engine))
    history = HistoryService(storage)
    assert history.process(dep_id) == NOT_COMPARABLE
    with engine.connect() as conn:
        reasons = conn.execute(text("SELECT reasons FROM assessment_comparisons")).scalar()
        state = conn.execute(text("SELECT state FROM finding_lifecycle_events")).scalar()
    assert "no project recorded" in str(reasons) and state == "UNKNOWN"
    engine.dispose()

    command.downgrade(alembic_config(database_url), "0004")
    engine = make_engine(database_url)
    assert not (LIFECYCLE_TABLES & set(inspect(engine).get_table_names()))
    assert _columns(database_url) == KNOWN_SCHEMAS["0004"]
    with engine.connect() as conn:
        assert [tuple(r) for r in conn.execute(text("SELECT * FROM deployments ORDER BY id"))] == before
        assert conn.execute(text("SELECT count(*) FROM findings")).scalar() == 1
    engine.dispose()
    assert upgrade_database(database_url) == HEAD
