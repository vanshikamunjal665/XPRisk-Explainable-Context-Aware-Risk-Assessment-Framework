"""End-to-end assessment use case (Phase 12).

This is the piece that was missing. Until now the repository could run
scanners, normalize their output, score the result and explain it, but no single
callable joined those steps into one durable assessment — the dashboard composed
them in memory and discarded the result, so nothing was ever written.

``ScanService.assess`` performs the whole sequence and persists it:

1. run the selected scanners (:mod:`scanners.scanner_service`), failing soft
2. normalize the native output (:mod:`normalizer.normalizer`)
3. score the findings against the deployment context (:mod:`risk_engine`)
4. explain the result (:mod:`explainability`)
5. write the deployment, its findings and every contribution

Two properties are deliberate and tested:

**One failing tool never fails the scan.** Each scanner reports its own
``ScannerStatus``. A missing binary, a non-zero exit or a malformed report is
recorded against that tool and the remaining tools still contribute. The
deployment is always created, so a scan that found nothing is still a fact worth
storing.

**No scanner coverage is never SAFE (Sprint 1, A1).** Failing soft per tool
must not mean failing *open*. Each selected scanner's status is classified by
:func:`risk_engine.coverage.evaluate_coverage`: ``SUCCESS`` and ``NO_FINDINGS``
count as completed, everything else does not. The persisted and returned
``decision`` is the more restrictive of the score band and the coverage floor
(by default ``BLOCK`` when nothing completed or nothing was selected, ``WARNING``
when only some scanners completed). The score itself is unchanged and the band it
maps to is returned as ``score_decision``.

**Configuration is the process configuration (Sprint 1, A3).** Unless a test
injects its own, the risk engine is built from
:func:`backend.app.config.get_risk_settings` and the coverage policy from
:func:`backend.app.config.get_coverage_policy`, so the ``XPRISK_*`` variables
actually reach the score and the decision.

**A finding-level breakdown is stored, not just a score.** Every contribution is
persisted to ``risk_factors``. Storing only ``risk_score`` would make a past
explanation impossible to reproduce once the settings change; storing the
contributions means the historical explanation can be rebuilt. That is the whole
reason ``risk_factors`` exists as a table.

**The whole assessment is stored, in one transaction (Sprint 3, B1 + A7).**
:meth:`StorageService.save_assessment` writes the deployment with both decisions,
every score, the full context, the settings snapshot and scanner coverage, plus
its findings (with their stable ids) and contributions, atomically. A failure
part-way leaves nothing behind, and
:meth:`StorageService.load_assessment` can rebuild the explanation later without
rerunning a scanner.

This module knows about the domain packages and the database, and nothing else.
It performs no risk arithmetic of its own and builds no command strings.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from backend.app.services.storage_service import StorageService

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ScanRequest:
    """What to scan, and the context to score it in.

    Mirrors the arguments of :meth:`scanners.scanner_service.ScannerService.collect`
    plus the deployment metadata. Context values are plain strings here; they are
    validated by the request schema at the HTTP boundary and, defensively, by the
    context model itself.
    """

    # Deployment identity
    commit_id: str | None = None
    branch: str = ""
    project: str | None = None
    environment: str = "development"
    exposure: str = "internal"
    change_status: str = "new"

    # Scanner selection
    gitleaks: bool = False
    trivy: bool = False
    checkov: bool = False
    sonarqube: bool = False

    # Scanner targets
    gitleaks_target: str = "."
    gitleaks_mode: str = "dir"
    gitleaks_config: str | None = None
    trivy_image: str = ""
    trivy_severities: str | None = None
    checkov_path: str = "."
    checkov_framework: str = "terraform"
    #: A local directory for Trivy to scan with ``trivy fs`` instead of
    #: ``trivy_image``. Set only by the repository-scan use case.
    trivy_path: str | None = None

    #: scanner name -> fixture path. Replays recorded output instead of executing
    #: the tool. Keyed by tool so the caller can never substitute a fixture for a
    #: scanner it did not select.
    fixtures: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ScanOutcome:
    """Everything one assessment produced, plus where it was stored."""

    deployment_id: int
    risk_score: float
    #: Final decision: the more restrictive of ``score_decision`` and the
    #: coverage floor. This is what is persisted and what a gate should read.
    decision: str
    base_score: float
    total_raw: float
    finding_count: int
    context: dict[str, Any]
    statuses: dict[str, str]
    errors: list[dict[str, Any]]
    severity_breakdown: dict[str, int]
    category_breakdown: dict[str, int]
    explanation: Any
    recommendation: Any
    assessment: Any = None  # retained for in-process callers, not serialized
    #: The band the risk score alone maps to.
    score_decision: str = ""
    #: ``CoverageAssessment.to_dict()``: level, floor, completed and incomplete
    #: scanners, and the policy applied.
    coverage: dict[str, Any] = field(default_factory=dict)
    #: ``scan`` or ``evaluate``.
    source: str = "scan"
    #: scanner name -> ``REAL`` | ``FIXTURE`` for every scanner that produced output.
    data_origins: dict[str, str] = field(default_factory=dict)


# -- fixture policy (Sprint 4) ---------------------------------------------------

#: The repository root, and the only directory fixture paths may resolve into.
REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES_DIR = REPO_ROOT / "fixtures"

#: ``APP_ENV`` values treated as production.
PRODUCTION_ENVIRONMENTS = frozenset({"production", "prod"})


class FixtureAccessError(ValueError):
    """A fixture path was refused. ``status_code`` is the HTTP status to use."""

    def __init__(self, message: str, status_code: int = 422) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class FixturePolicy:
    """Which fixture files ``POST /scan`` may replay.

    Before Sprint 4 a fixture path was handed straight to ``Path.read_text``, so a
    caller could make the server open any file it could read (``../../.env``,
    ``C:/Windows/win.ini``) and learn from the reply whether it parsed. Now a path
    must resolve, after following ``..`` and symlinks, to an existing ``.json``
    file inside an approved directory, and fixture replay is switched off
    entirely when the application runs in production.
    """

    enabled: bool = True
    roots: tuple[Path, ...] = (FIXTURES_DIR,)

    @classmethod
    def for_environment(cls, app_env: str) -> "FixturePolicy":
        return cls(enabled=app_env.strip().lower() not in PRODUCTION_ENVIRONMENTS)

    def resolve(self, scanner: str, raw: str) -> Path:
        if not self.enabled:
            raise FixtureAccessError(
                "fixture replay is disabled when APP_ENV is production; run the real scanner "
                "or submit its report to POST /risk/evaluate",
                status_code=403,
            )
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            raise FixtureAccessError(f"{scanner}: fixture path is empty or invalid")
        # Treat ``\`` as a separator on every platform. On Windows it already is
        # one; on POSIX it is an ordinary filename character, so a Windows-style
        # ``fixtures\gitleaks\x.json`` named a single nonexistent file on a
        # Linux CI runner. Normalising happens *before* resolution, so ``..``
        # written with backslashes is still followed and still caught by the
        # containment check below.
        candidate = Path(raw.replace("\\", "/"))
        if not candidate.is_absolute():
            # Relative to the repository, not to whatever directory the server
            # happened to be started from.
            candidate = REPO_ROOT / candidate
        try:
            resolved = candidate.resolve(strict=True)
        except (OSError, RuntimeError):
            raise FixtureAccessError(f"{scanner}: fixture not found in an approved fixture directory") from None
        allowed = [root.resolve() for root in self.roots]
        if not any(resolved.is_relative_to(root) for root in allowed):
            raise FixtureAccessError(f"{scanner}: fixture path is outside the approved fixture directory")
        if not resolved.is_file() or resolved.suffix.lower() != ".json":
            raise FixtureAccessError(f"{scanner}: a fixture must be an existing .json file")
        return resolved


def _default_fixture_policy() -> FixturePolicy:
    from backend.app.config import get_app_settings

    return FixturePolicy.for_environment(get_app_settings().app_env)


# -- caller-supplied reports (POST /risk/evaluate) --------------------------------


class MalformedReportError(ValueError):
    """A submitted scanner report could not be parsed. Nothing was stored."""

    def __init__(self, scanner: str, reason: str) -> None:
        super().__init__(f"{scanner}: malformed report: {reason}")
        self.scanner = scanner
        self.reason = reason


@dataclass(frozen=True)
class ScannerReport:
    """One scanner's native JSON output, already decoded, and where it came from."""

    scanner: str
    #: ``REAL`` (output of an actual scanner run) or ``FIXTURE`` (recorded/sample data).
    data_origin: str
    report: Any
    target: str = ""


@dataclass(frozen=True)
class ScannerFailure:
    """A scanner the caller ran that did not complete. Counts against coverage."""

    scanner: str
    status: str
    error: str | None = None


@dataclass(frozen=True)
class EvaluateRequest:
    """Score caller-supplied scanner reports: no scanner is executed."""

    reports: tuple[ScannerReport, ...] = ()
    failures: tuple[ScannerFailure, ...] = ()
    commit_id: str | None = None
    branch: str = ""
    project: str | None = None
    environment: str = "development"
    exposure: str = "internal"
    change_status: str = "new"


def _parse_report(scanner: str, report: Any) -> list[Any]:
    """Run the scanner's own parser over a decoded report. Raises ``MalformedReportError``."""

    from scanners.checkov_scanner import parse_checkov_report
    from scanners.gitleaks_scanner import parse_gitleaks_report
    from scanners.sonarqube_scanner import parse_issues_payload
    from scanners.trivy_scanner import parse_trivy_report

    text_parsers = {
        "gitleaks": parse_gitleaks_report,
        "trivy": parse_trivy_report,
        "checkov": parse_checkov_report,
    }
    try:
        if scanner == "sonarqube":
            return parse_issues_payload(report)
        if scanner in text_parsers:
            return text_parsers[scanner](json.dumps(report))
    except (ValueError, TypeError, AttributeError) as exc:
        raise MalformedReportError(scanner, str(exc)) from None
    raise MalformedReportError(scanner, "unknown scanner")


def build_collection(reports: tuple[ScannerReport, ...], failures: tuple[ScannerFailure, ...]) -> Any:
    """Turn submitted reports into the same ``CollectionResult`` a live scan yields.

    Every report is parsed before anything else happens, so one malformed report
    rejects the whole request and nothing is scored or stored.
    """

    from scanners.base import DataOrigin, ScannerResult, ScannerStatus
    from scanners.scanner_service import CollectionResult, ScannerErrorRecord

    parsed = [(r, _parse_report(r.scanner, r.report)) for r in reports]
    collection = CollectionResult()
    for report, findings in parsed:
        status = ScannerStatus.SUCCESS if findings else ScannerStatus.NO_FINDINGS
        result = ScannerResult(
            report.scanner, status, DataOrigin(report.data_origin), report.target or "<submitted report>",
            findings=findings,
        )
        collection.results[report.scanner] = result
        collection.findings[report.scanner] = list(findings)
        collection.statuses[report.scanner] = status
    for failure in failures:
        status = ScannerStatus(failure.status)
        collection.results[failure.scanner] = ScannerResult(
            failure.scanner, status, DataOrigin.REAL, "<submitted report>", error=failure.error
        )
        collection.findings[failure.scanner] = []
        collection.statuses[failure.scanner] = status
        collection.errors[failure.scanner] = ScannerErrorRecord(
            scanner=failure.scanner, status=status, error=failure.error, findings_returned=0
        )
    return collection




class ScanService:
    """Compose the scanners, the normalizer, the risk engine and storage."""

    def __init__(
        self,
        storage: StorageService | None = None,
        scanner_service: Any | None = None,
        engine: Any | None = None,
        coverage_policy: Any | None = None,
        fixture_policy: FixturePolicy | None = None,
    ) -> None:
        """Every collaborator is injectable.

        Tests build a service against a temporary database and fixture files; no
        security tool is executed and no real database is touched. Anything not
        injected comes from the process configuration in :mod:`backend.app.config`.
        """

        self._storage = storage or StorageService()
        self._scanners = scanner_service
        self._engine = engine
        self._coverage_policy = coverage_policy
        self._fixture_policy = fixture_policy

    @property
    def storage(self) -> StorageService:
        """The storage this service writes to; the read side shares it."""

        return self._storage

    def _scanner_service(self) -> Any:
        if self._scanners is not None:
            return self._scanners
        from scanners.scanner_service import ScannerService

        return ScannerService()

    def _risk_engine(self) -> Any:
        if self._engine is not None:
            return self._engine
        from backend.app.config import get_risk_settings
        from risk_engine.engine import RiskEngine

        return RiskEngine(get_risk_settings())

    def _coverage(self) -> Any:
        if self._coverage_policy is not None:
            return self._coverage_policy
        from backend.app.config import get_coverage_policy

        return get_coverage_policy()

    def _fixtures(self) -> FixturePolicy:
        return self._fixture_policy or _default_fixture_policy()

    def with_scanner_service(self, scanner_service: Any) -> "ScanService":
        """A copy that runs ``scanner_service`` but shares everything else.

        Same storage, risk engine, coverage policy and fixture policy, so an
        assessment produced through the copy is scored and stored exactly as
        one produced through this service. Used by the repository scan to apply
        its own scanner timeouts.
        """

        return ScanService(
            storage=self._storage,
            scanner_service=scanner_service,
            engine=self._engine,
            coverage_policy=self._coverage_policy,
            fixture_policy=self._fixture_policy,
        )

    # -- the use cases --------------------------------------------------------

    def assess(self, request: ScanRequest) -> ScanOutcome:
        """Run, normalize, score, explain and persist one deployment.

        Never raises for a tool failure. A scanner that is missing, crashes or
        returns garbage is recorded in ``ScanOutcome.statuses`` and
        ``ScanOutcome.errors``; the assessment proceeds with whatever the other
        tools produced. Raises :class:`FixtureAccessError` for a refused fixture
        path, before any scanner runs.
        """

        # 0. Fixture paths are checked before anything runs or is stored.
        policy = self._fixtures()
        fixtures = {name: str(policy.resolve(name, path)) for name, path in request.fixtures.items()}

        # 1. Run the scanners. `collect` already fails soft per tool.
        #    ``trivy_path`` is passed only when set, so a scanner service that
        #    predates it keeps working for every existing caller.
        extra = {"trivy_path": request.trivy_path} if request.trivy_path else {}
        collection = self._scanner_service().collect(
            gitleaks=request.gitleaks,
            trivy=request.trivy,
            checkov=request.checkov,
            sonarqube=request.sonarqube,
            gitleaks_target=request.gitleaks_target,
            gitleaks_mode=request.gitleaks_mode,
            gitleaks_config=request.gitleaks_config,
            trivy_image=request.trivy_image,
            trivy_severities=request.trivy_severities,
            checkov_path=request.checkov_path,
            checkov_framework=request.checkov_framework,
            fixtures=fixtures,
            **extra,
        )
        return self._assess_collection(
            collection,
            source="scan",
            commit_id=request.commit_id,
            branch=request.branch,
            project=request.project,
            environment=request.environment,
            exposure=request.exposure,
            change_status=request.change_status,
        )

    def evaluate(self, request: EvaluateRequest) -> ScanOutcome:
        """Score and persist caller-supplied scanner reports (``POST /risk/evaluate``).

        No scanner is executed and no file is read. Each report is parsed by the
        scanner's own parser and then follows exactly the path a live scan's
        output follows: normalize, score, apply coverage, explain, persist
        atomically. Raises :class:`MalformedReportError` before anything is
        stored if any report cannot be parsed.
        """

        collection = build_collection(tuple(request.reports), tuple(request.failures))
        return self._assess_collection(
            collection,
            source="evaluate",
            commit_id=request.commit_id,
            branch=request.branch,
            project=request.project,
            environment=request.environment,
            exposure=request.exposure,
            change_status=request.change_status,
        )

    def _record_history(self, deployment_id: int) -> None:
        from backend.app.services.history_service import HistoryService

        try:
            HistoryService(self._storage).process(deployment_id)
        except Exception:  # noqa: BLE001 - derived data; logged and retried lazily
            logger.exception("lifecycle processing failed for deployment %s; it will be retried", deployment_id)

    def _assess_collection(
        self,
        collection: Any,
        *,
        source: str,
        commit_id: str | None,
        branch: str,
        environment: str,
        project: str | None = None,
        exposure: str,
        change_status: str,
    ) -> ScanOutcome:
        from explainability.explanation import build_explanation
        from explainability.recommendation import build_recommendation
        from normalizer.normalizer import normalize_collection
        from risk_engine.coverage import evaluate_coverage

        engine = self._risk_engine()

        # 2. Translate to the canonical finding shape.
        findings = normalize_collection(collection)

        # 3. Score. An unrecognised context value raises here rather than
        #    silently defaulting, which is why the schema validates it first.
        context = engine.context_model.build(
            environment=environment,
            exposure=exposure,
            change_status=change_status,
        )
        assessment = engine.assess(findings, context)

        # 3b. Coverage. Which selected scanners actually completed decides the
        #     minimum decision; the score is not touched.
        coverage = evaluate_coverage(
            collection.statuses,
            errors={name: record.error for name, record in collection.errors.items()},
            policy=self._coverage(),
        )
        decision = coverage.apply(assessment.decision)

        # 4. Explain, before persisting, so a failure cannot leave a scored row
        #    with no way to describe it.
        explanation = build_explanation(assessment, coverage=coverage)
        recommendation = build_recommendation(assessment, coverage=coverage)

        # ScannerStatus is a str Enum, but `.value` is taken explicitly so the
        # value is a plain string and survives JSON encoding unchanged.
        statuses = {
            name: (status.value if hasattr(status, "value") else str(status))
            for name, status in collection.statuses.items()
        }
        errors = [
            {**record.to_dict(), "scanner": name}
            for name, record in collection.errors.items()
        ]
        data_origins = _data_origins(collection.results)

        # 5. Persist the complete assessment in one transaction: the deployment
        #    (scores, decisions, context, settings, coverage), its findings and
        #    its contributions. If any write fails, none is kept and this raises.
        deployment = self._storage.save_assessment(
            assessment=assessment,
            findings=findings,
            coverage=coverage,
            statuses=statuses,
            errors=errors,
            commit_id=commit_id,
            branch=branch,
            project=project,
            assessment_source=source,
            data_origins=data_origins,
        )
        # 6. Phase 17: classify its findings against history, in a separate
        #    transaction. Derived data only: a failure here never loses or fails
        #    the assessment; the analytics endpoints catch up on the next read.
        self._record_history(deployment.id)

        return ScanOutcome(
            deployment_id=deployment.id,
            risk_score=assessment.risk_score,
            decision=decision.value,
            base_score=assessment.base_score,
            total_raw=assessment.total_raw,
            finding_count=assessment.finding_count,
            context=context.to_dict(),
            statuses=statuses,
            errors=errors,
            severity_breakdown=dict(assessment.severity_breakdown),
            category_breakdown=dict(assessment.category_breakdown),
            explanation=explanation,
            recommendation=recommendation,
            assessment=assessment,
            score_decision=assessment.decision.value,
            coverage=coverage.to_dict(),
            source=source,
            data_origins=data_origins,
        )


def _data_origins(results: Mapping[str, Any]) -> dict[str, str]:
    """``REAL``/``FIXTURE`` for every scanner that produced usable output.

    A scanner that did not complete produced no data, so it has no origin; it is
    reported through ``statuses`` and ``errors`` instead.
    """

    usable = {"SUCCESS", "NO_FINDINGS"}
    out: dict[str, str] = {}
    for name, result in results.items():
        status = getattr(result.status, "value", result.status)
        origin = getattr(result, "data_origin", None)
        if status in usable and origin is not None:
            out[name] = getattr(origin, "value", str(origin))
    return out
