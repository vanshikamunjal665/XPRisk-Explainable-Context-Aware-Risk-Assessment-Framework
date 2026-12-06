"""Guards for the claims made in ``docs/api.md`` and ``docs/architecture.md``.

Why this file exists
--------------------
Those two documents state numbers and name specific tests. A number in prose is
the easiest kind of claim to let rot: the code changes, the document does not, and
nothing fails. This project has already been bitten by exactly that — README §17
documented four endpoints that all returned 404.

So every checkable claim in the API and architecture docs is asserted here. What
is *not* asserted is equally deliberate: narrative about why a boundary exists,
and anything already enforced by the test that produced the figure.

The claims under test
---------------------
* ``51.36`` / ``WARNING`` for two Gitleaks findings in production/internet-facing.
* ``base_score`` 32.1, and that the same findings score *lower* in
  development/internal.
* Named test functions actually exist, so a document cannot cite a test that has
  been renamed or deleted.
* Structural claims that are cheap to check and expensive to get wrong: the
  scanners run sequentially, the three writes share one transaction, and the
  dashboard reads only through the API.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from backend.app.config import AppSettings
from backend.app.database.database import Base, make_engine, make_session_factory
from backend.app.services.scan_service import ScanRequest, ScanService
from backend.app.services.storage_service import StorageService

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS = REPO_ROOT / "docs"
GITLEAKS_FIXTURE = "fixtures/gitleaks/secrets_detected.json"


@pytest.fixture()
def storage(tmp_path) -> StorageService:
    engine = make_engine(f"sqlite:///{(tmp_path / 'docs.db').as_posix()}")
    Base.metadata.create_all(engine)
    return StorageService(make_session_factory(engine))


def _assess(storage: StorageService, **context) -> object:
    return ScanService(storage=storage).assess(
        ScanRequest(
            gitleaks=True,
            fixtures={"gitleaks": GITLEAKS_FIXTURE},
            **context,
        )
    )


# -- the figures quoted in docs/api.md --------------------------------------


@pytest.mark.integration
@pytest.mark.fixture
def test_the_response_shape_quoted_in_api_md_is_accurate(storage):
    """The worked example in ``docs/api.md`` is copied from a real response.

    If the model changes, this fails and the document must be regenerated rather
    than left asserting a score nothing produces.
    """

    outcome = _assess(
        storage, environment="production", exposure="internet-facing", change_status="new"
    )

    assert outcome.risk_score == pytest.approx(51.36)
    assert outcome.decision == "WARNING"
    assert outcome.base_score == pytest.approx(32.1)
    assert outcome.total_raw == pytest.approx(22.1)
    assert outcome.finding_count == 2
    assert outcome.statuses == {"gitleaks": "SUCCESS"}
    assert outcome.errors == []
    assert outcome.severity_breakdown == {"HIGH": 1, "CRITICAL": 1}
    assert outcome.explanation.headline == "Risk score 51.4/100 -> WARNING"


@pytest.mark.integration
@pytest.mark.fixture
def test_the_headline_rounds_but_the_score_does_not(storage):
    """``51.36`` in the JSON and ``51.4`` in the headline are not a contradiction.

    The headline is human-facing and rounds to one decimal; the response field is
    the value itself. Documenting both without this test looks like a bug.
    """

    outcome = _assess(storage, environment="production", exposure="internet-facing")

    assert round(outcome.risk_score, 1) == 51.4
    assert outcome.explanation.headline.startswith("Risk score 51.4/100")


@pytest.mark.integration
@pytest.mark.fixture
def test_the_context_comparison_quoted_in_api_md_holds(storage):
    """``docs/api.md`` says the same findings score 36.915 in development/internal.

    An earlier draft of both the document and this test said 36.9. That is the
    *displayed* value — the dashboard rounds the headline to one decimal — and
    using it here would have left a claim that looked right and was 0.015 out.
    """

    high = _assess(storage, environment="production", exposure="internet-facing")
    low = _assess(storage, environment="development", exposure="internal")

    assert low.risk_score == pytest.approx(36.915)
    assert round(low.risk_score, 1) == 36.9
    assert low.risk_score < high.risk_score


@pytest.mark.integration
@pytest.mark.fixture
def test_the_category_breakdown_quoted_in_api_md_holds(storage):
    """Both fixture findings are secrets, so the single category is SECRET.

    The category name is singular, which reads oddly next to a key like
    ``category_breakdown`` and is exactly the kind of thing a document gets
    pluralised by hand. Hence the assertion.
    """

    outcome = _assess(storage, environment="production", exposure="internet-facing")
    assert outcome.category_breakdown == {"SECRET": 2}


# -- cross-references resolve ------------------------------------------------


def _defined_test_names() -> set[str]:
    names: set[str] = set()
    for path in (REPO_ROOT / "tests").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                names.add(node.name)
    return names


@pytest.mark.unit
@pytest.mark.parametrize("document", ["api.md", "architecture.md"])
def test_every_test_named_in_the_docs_exists(document):
    """A document must not cite a test that has been renamed or deleted.

    These citations are how a reader finds the guarantee behind a claim. A
    dangling one turns a verifiable statement into decoration.
    """

    text = (DOCS / document).read_text(encoding="utf-8")
    cited = set(re.findall(r"`(test_[a-z0-9_]+)`", text))

    assert cited, "the document cites no tests; the regex or the document changed"
    assert cited <= _defined_test_names(), f"cited but undefined: {sorted(cited - _defined_test_names())}"


@pytest.mark.unit
@pytest.mark.parametrize("document", ["api.md", "architecture.md"])
def test_every_relative_link_in_the_docs_resolves(document):
    """No dead links in the documentation set."""

    text = (DOCS / document).read_text(encoding="utf-8")
    targets = re.findall(r"\]\((?!https?:)([^)#]+)", text)

    missing = [t for t in targets if not (DOCS / t).exists()]
    assert not missing, f"dead links in docs/{document}: {missing}"


@pytest.mark.unit
def test_docs_readme_lists_the_documents_that_exist():
    """``docs/README.md`` must not promise a document that was never written."""

    index = (DOCS / "README.md").read_text(encoding="utf-8")
    linked = set(re.findall(r"\]\((?!https?:)([^)#]+\.md)\)", index))

    assert linked
    assert linked <= {p.name for p in DOCS.glob("*.md")}, (
        "docs/README.md links to a document that does not exist"
    )


# -- structural claims -------------------------------------------------------


@pytest.mark.unit
def test_the_scanners_are_claimed_to_run_sequentially_because_they_do():
    """``docs/architecture.md`` lists sequential execution as a limitation.

    If someone parallelises `collect`, that bullet is wrong and a real cost
    disappears — so the claim is asserted in the direction that catches the
    change.
    """

    source = (REPO_ROOT / "scanners" / "scanner_service.py").read_text(encoding="utf-8")
    assert "ThreadPoolExecutor" not in source and "asyncio" not in source
    assert "Run the selected scanners sequentially" in source


@pytest.mark.integration
@pytest.mark.fixture
def test_the_three_writes_share_one_transaction(storage):
    """``docs/architecture.md`` says the three writes are atomic (Sprint 3, A7).

    This used to assert the *absence* of a transaction, by searching
    ``scan_service.py`` for ``.begin(``. Sprint 3 put the transaction in
    ``StorageService.save_assessment``, so that text search kept passing while
    the documented limitation it guarded had stopped being true. The claim is
    now asserted in the direction it holds, and the stale bullet is gone.
    ``tests/test_assessment_persistence.py`` injects failures to prove it.
    """

    text = (DOCS / "architecture.md").read_text(encoding="utf-8")
    assert "No transactional boundary" not in text

    source = (REPO_ROOT / "backend" / "app" / "services" / "scan_service.py").read_text(encoding="utf-8")
    assert "save_assessment(" in source
    for separate_write in ("create_deployment(", "save_findings(", "save_risk_factors("):
        assert separate_write not in source

    outcome = _assess(storage, environment="production", exposure="internet-facing")
    assert len(storage.get_risk_factors(outcome.deployment_id)) == 2


@pytest.mark.unit
def test_the_dashboard_reads_only_through_the_api():
    """``docs/architecture.md`` and README §13 say the dashboard is an API client.

    Inverted in Sprint 5 from ``test_the_dashboard_still_makes_no_http_call``:
    the dashboard used to import the engine and storage and was documented as
    engine-bound. It must now import none of them, and must reach the API
    through ``dashboard/api_client.py``.
    """

    banned = {"risk_engine", "scanners", "normalizer", "explainability", "backend", "sqlalchemy"}
    for path in (REPO_ROOT / "dashboard").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [node.module or ""]
            else:
                continue
            for module in modules:
                assert module.split(".")[0] not in banned, f"dashboard/{path.name} imports {module}"
    assert "import httpx" in (REPO_ROOT / "dashboard" / "api_client.py").read_text(encoding="utf-8")
    text = (DOCS / "architecture.md").read_text(encoding="utf-8")
    assert "engine-bound" not in text and "API client" in text


@pytest.mark.unit
def test_the_api_docs_admit_what_is_missing():
    """``docs/api.md`` keeps a "What is not here" section.

    An API document that only lists what works tends to read as a finished API.
    The read API now exists (Sprint 4), so "no read api" is no longer an
    admission to make. A shared bearer token now exists too, so "no
    authentication" is not either; the absence of per-user identity and of
    rate limiting still are.
    """

    text = (DOCS / "api.md").read_text(encoding="utf-8").lower()
    for admission in ("what is not here", "no per-user identity", "no request size or rate limiting"):
        assert admission in text, f"docs/api.md no longer states: {admission}"


@pytest.mark.integration
def test_the_endpoint_count_in_the_docs_is_the_real_one():
    """The tables in ``docs/api.md`` must not drift from the mounted routes.

    Counted from the OpenAPI schema rather than hardcoded, so adding a route
    without documenting it fails here.
    """

    from backend.app.main import create_app

    paths = create_app(AppSettings(app_name="XPRisk", app_env="test", database_url="sqlite:///")).openapi()["paths"]
    implemented = {p for p in paths if p not in {"/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"}}

    assert implemented == {
        "/health", "/scan", "/scan/repository", "/deployments", "/deployments/{deployment_id}",
        "/deployments/{deployment_id}/findings", "/risk/{deployment_id}", "/risk/evaluate",
        "/explanation/{deployment_id}", "/trends", "/findings",
        "/analytics/overview",
        "/analytics/findings/lifecycle",
        "/analytics/findings/new",
        "/analytics/findings/resolved",
        "/analytics/findings/recurring",
        "/github-assessments",
        "/github-assessments/{job_id}",
        "/github-assessments/{job_id}/result",
        "/analytics/risk-trends",
        "/analytics/scanners",
        "/analytics/assessments/{deployment_id}/comparison",
    }

    text = (DOCS / "api.md").read_text(encoding="utf-8")
    done_rows = [line for line in text.splitlines() if line.startswith("| `") and "| done |" in line]
    assert len(done_rows) == len(implemented), (
        f"docs/api.md marks {len(done_rows)} endpoints done but {len(implemented)} "
        f"are implemented: {sorted(implemented)}"
    )

@pytest.mark.unit
def test_every_document_is_listed_in_the_docs_index():
    docs = Path(__file__).resolve().parent.parent / "docs"
    index = (docs / "README.md").read_text(encoding="utf-8")
    missing = [p.name for p in sorted(docs.glob("*.md")) if p.name != "README.md" and f"]({p.name})" not in index]
    assert not missing, f"not listed in docs/README.md: {missing}"


@pytest.mark.unit
def test_relative_links_in_markdown_resolve():
    """Every relative link in a Markdown file points at a file or directory that exists."""

    repo = Path(__file__).resolve().parent.parent
    skip = {".venv", "node_modules", ".git", ".pytest_cache", "site-packages"}
    # Any virtual environment in the checkout (e.g. the gitignored checkov-env/
    # holding a scanner install) is third-party code, not project documentation.
    # A venv is recognised by its pyvenv.cfg, whatever it is called.
    venvs = {cfg.parent for cfg in repo.glob("*/pyvenv.cfg")}
    broken = []
    for doc in sorted(repo.rglob("*.md")):
        if skip & set(doc.relative_to(repo).parts) or any(doc.is_relative_to(v) for v in venvs):
            continue
        text = re.sub(r"```.*?```", "", doc.read_text(encoding="utf-8"), flags=re.S)
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            path = target.split("#", 1)[0]
            if path and not re.match(r"^[a-z][a-z0-9+.-]*:", path) and not (doc.parent / path).exists():
                broken.append(f"{doc.relative_to(repo).as_posix()} -> {target}")
    assert not broken, "broken relative links:\n" + "\n".join(broken)
