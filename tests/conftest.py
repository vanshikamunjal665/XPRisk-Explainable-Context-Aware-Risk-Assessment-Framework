"""Database fixtures shared by the Sprint 3 persistence tests.

``database_url``
    A fresh, empty database, once per backend:

    * ``sqlite``     - always runs: a file in pytest's ``tmp_path``.
    * ``postgresql`` - runs only when ``XPRISK_TEST_POSTGRES_URL`` points at a
      PostgreSQL server the tests may create databases on, for example
      ``postgresql://postgres:secret@127.0.0.1:5432/postgres``. Each test gets
      its own ``xprisk_test_<random>`` database, dropped afterwards, so tests
      never share state and never touch the database in the URL itself.
      Without the variable these cases are *skipped*, visibly, not passed,
      unless ``XPRISK_REQUIRE_POSTGRES_TESTS=1`` (set in CI), which makes a
      missing URL a failure.

``migrated_url``
    ``database_url`` brought to the latest Alembic revision. The schema comes
    from the migrations, not from ``Base.metadata.create_all``, so these tests
    exercise the schema a real deployment gets.
"""

from __future__ import annotations

import os
import uuid

import pytest

#: A token in the developer's shell (the CLI and dashboard read it too) would turn
#: on authentication in every application the suite builds. Tests that exercise
#: authentication pass a token explicitly, so the ambient one is dropped here,
#: before any test module imports ``backend.app.main``.
os.environ.pop("XPRISK_API_TOKEN", None)

POSTGRES_ENV = "XPRISK_TEST_POSTGRES_URL"
#: Set to ``1`` (as CI does) to make a missing PostgreSQL URL a failure, not a skip.
REQUIRE_POSTGRES_ENV = "XPRISK_REQUIRE_POSTGRES_TESTS"


def _postgres_database(admin_url: str):
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    from backend.app.database.database import normalize_database_url

    admin_url = normalize_database_url(admin_url)
    name = f"xprisk_test_{uuid.uuid4().hex[:12]}"
    admin = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    url = make_url(admin_url).set(database=name).render_as_string(hide_password=False)
    return admin, name, url


@pytest.fixture(params=["sqlite", "postgresql"])
def database_url(request, tmp_path):
    if request.param == "sqlite":
        yield f"sqlite:///{(tmp_path / 'xprisk_test.db').as_posix()}"
        return

    admin_url = os.environ.get(POSTGRES_ENV)
    if not admin_url:
        if os.environ.get(REQUIRE_POSTGRES_ENV) == "1":
            # CI provides a PostgreSQL service; a missing URL there is a broken
            # pipeline, and skipping would turn it into a quiet green run.
            pytest.fail(f"{REQUIRE_POSTGRES_ENV}=1 but {POSTGRES_ENV} is not set; the PostgreSQL cases must run")
        pytest.skip(f"PostgreSQL not configured: set {POSTGRES_ENV} to run these cases")

    from sqlalchemy import text

    admin, name, url = _postgres_database(admin_url)
    try:
        yield url
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.fixture()
def migrated_url(database_url):
    from backend.app.database.migrations import upgrade_database

    upgrade_database(database_url)
    return database_url


@pytest.fixture()
def migrated_storage(migrated_url):
    from backend.app.database.database import make_engine, make_session_factory
    from backend.app.services.storage_service import StorageService

    engine = make_engine(migrated_url)
    yield StorageService(make_session_factory(engine))
    engine.dispose()


# -- API fixtures (Sprint 4) ----------------------------------------------------


@pytest.fixture()
def api_service(migrated_storage):
    """A ScanService on the migrated database that never executes a scanner.

    Risk settings and coverage policy are the documented defaults, injected so
    no ``XPRISK_*`` variable in the developer's environment can change a result.
    """

    from backend.app.services.scan_service import FixturePolicy, ScanService
    from risk_engine.coverage import CoveragePolicy
    from risk_engine.engine import RiskEngine
    from scanners.scanner_service import ScannerService

    return ScanService(
        storage=migrated_storage,
        scanner_service=ScannerService(),
        engine=RiskEngine(),
        coverage_policy=CoveragePolicy(),
        fixture_policy=FixturePolicy(),
    )


@pytest.fixture()
def api(api_service, migrated_url):
    """A TestClient for the real application over the migrated database."""

    from fastapi.testclient import TestClient

    from backend.app.config import AppSettings
    from backend.app.main import create_app

    app = create_app(
        AppSettings(app_name="XPRisk", app_env="test", database_url=migrated_url),
        scan_service=api_service,
    )
    with TestClient(app) as client:
        yield client
