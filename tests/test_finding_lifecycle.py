"""Finding lifecycle and comparison compatibility (Phase 17).

Compatibility rules are tested as pure functions; lifecycle processing runs on
SQLite and, when ``XPRISK_TEST_POSTGRES_URL`` is set, PostgreSQL (the
``migrated_storage`` fixture).
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from backend.app.models import AssessmentComparison, Deployment, FindingHistory, FindingLifecycleEvent
from backend.app.services.history_service import (
    COMPARED,
    NO_BASELINE,
    NOT_COMPARABLE,
    AssessmentView,
    HistoryService,
    comparability_reasons,
    compatibility,
)

T0 = datetime(2026, 3, 1, tzinfo=timezone.utc)
COMPLETED = {"SUCCESS", "NO_FINDINGS"}


# -- helpers -----------------------------------------------------------------------------


def seed(storage, day, findings=(), *, project="acme/app", branch="main", environment="production",
         source="evaluate", statuses=None, origins=None, level=None, scheme="v2", record=True,
         exposure="internal", risk_score=20.0, risk_settings=None):
    """Store one assessment shaped like ``save_assessment`` writes it.

    ``findings`` are uids (Gitleaks) or ``(TOOL, uid)`` pairs.
    """

    statuses = {"gitleaks": "SUCCESS"} if statuses is None else statuses
    origins = {name: "REAL" for name in statuses} if origins is None else origins
    if level is None:
        done = [s for s in statuses.values() if s in COMPLETED]
        level = "FULL" if statuses and len(done) == len(statuses) else ("PARTIAL" if done else "NONE")
    items = [f if isinstance(f, tuple) else ("GITLEAKS", f) for f in findings]
    record_fields = dict(
        record_version=1, finding_id_scheme=scheme, assessment_source=source, project=project,
        coverage={"level": level, "incomplete": level != "FULL"}, scanner_statuses=statuses, data_origins=origins,
        exposure=exposure, change_status="new", finding_count=len(items), base_score=risk_score,
        risk_settings=risk_settings or {"weights": "default"}, score_snapshot={"uplift": {"capped_multiplier": 1.2}},
    ) if record else {}
    dep = storage.create_deployment(environment=environment, branch=branch, timestamp=T0 + timedelta(days=day),
                                    risk_score=risk_score, decision="WARNING", **record_fields)
    category = {"GITLEAKS": "SECRET", "TRIVY": "CONTAINER", "CHECKOV": "IAC", "SONARQUBE": "SOURCE_CODE"}
    storage.save_findings(dep.id, [
        {"id": uid, "tool": tool, "category": category[tool], "severity": "HIGH", "finding_id": f"rule-{uid}",
         "resource": f"res-{uid}", "metadata": {"package": f"pkg-{uid}"} if tool == "TRIVY" else {}}
        for tool, uid in items
    ])
    return dep.id


def events(storage, deployment_id=None):
    with storage.session_factory() as s:
        stmt = select(FindingLifecycleEvent.deployment_id, FindingLifecycleEvent.finding_uid,
                      FindingLifecycleEvent.state)
        if deployment_id is not None:
            stmt = stmt.where(FindingLifecycleEvent.deployment_id == deployment_id)
        return sorted(tuple(r) for r in s.execute(stmt))


def states(storage, deployment_id):
    return {uid: state for _, uid, state in events(storage, deployment_id)}


def history(storage, uid):
    with storage.session_factory() as s:
        rows = s.scalars(select(FindingHistory).where(FindingHistory.finding_uid == uid)).all()
        assert len(rows) == 1, f"{uid}: {len(rows)} history rows"
        s.expunge_all()
        return rows[0]


def comparison(storage, deployment_id):
    with storage.session_factory() as s:
        row = s.scalar(select(AssessmentComparison).where(AssessmentComparison.deployment_id == deployment_id))
        s.expunge_all()
        return row


def view(**overrides) -> AssessmentView:
    base = AssessmentView(id=1, timestamp=T0, project="acme/app", branch="main", environment="production",
                          source="evaluate", complete_record=True, coverage_level="FULL",
                          statuses={"gitleaks": "SUCCESS", "trivy": "NO_FINDINGS"},
                          origins={"gitleaks": "REAL", "trivy": "REAL"}, finding_id_scheme="v2")
    return replace(base, **overrides)


# -- compatibility (pure) ----------------------------------------------------------------


@pytest.mark.unit
def test_two_complete_assessments_of_one_stream_are_compatible():
    verdict = compatibility(view(id=2), view(id=1))
    assert verdict.compatible and verdict.reasons == ()


@pytest.mark.unit
@pytest.mark.parametrize(("field", "value", "expected"), [
    ("project", "acme/other", "different project"),
    ("branch", "release", "different branch"),
    ("environment", "staging", "different environment"),
    ("source", "scan", "different assessment source"),
    ("finding_id_scheme", "v1", "different finding-id scheme"),
])
def test_assessments_from_different_streams_are_never_compared(field, value, expected):
    verdict = compatibility(view(id=2, **{field: value}), view(id=1))
    assert not verdict.compatible
    assert any(expected in r for r in verdict.reasons), verdict.reasons


@pytest.mark.unit
def test_real_is_never_compared_with_fixture():
    fixture = view(id=2, origins={"gitleaks": "FIXTURE", "trivy": "REAL"})
    verdict = compatibility(fixture, view(id=1))
    assert not verdict.compatible
    assert any("gitleaks: FIXTURE vs REAL" in r for r in verdict.reasons)


@pytest.mark.unit
def test_a_different_scanner_scope_is_not_compatible():
    fewer = view(id=2, statuses={"gitleaks": "SUCCESS"}, origins={"gitleaks": "REAL"})
    verdict = compatibility(fewer, view(id=1))
    assert not verdict.compatible
    assert any("different scanner scope" in r and "trivy only in assessment 1" in r for r in verdict.reasons)


@pytest.mark.unit
@pytest.mark.parametrize("status", ["FAILED", "TIMEOUT", "UNAVAILABLE", "SKIPPED"])
def test_a_scanner_that_did_not_complete_makes_the_assessment_incomparable(status):
    failed = view(statuses={"gitleaks": "SUCCESS", "trivy": status}, coverage_level="PARTIAL")
    reasons = comparability_reasons(failed)
    assert any("coverage is PARTIAL" in r and f"trivy {status}" in r for r in reasons)
    assert not compatibility(failed, view(id=9)).compatible


@pytest.mark.unit
@pytest.mark.parametrize("level", ["PARTIAL", "NONE", None])
def test_only_full_coverage_is_comparable(level):
    assert comparability_reasons(view(coverage_level=level))


@pytest.mark.unit
def test_no_scanner_selected_is_incomparable():
    reasons = comparability_reasons(view(statuses={}, origins={}, coverage_level="NONE"))
    assert any("no scanner was selected" in r for r in reasons)


@pytest.mark.unit
@pytest.mark.parametrize(("overrides", "expected"), [
    ({"project": None}, "no project recorded"),
    ({"branch": ""}, "no branch recorded"),
    ({"source": None}, "assessment source"),
    ({"complete_record": False}, "complete records"),
    ({"origins": None}, "data origin (REAL/FIXTURE) not recorded"),
    ({"origins": {"gitleaks": "REAL"}}, "data origin not recorded for trivy"),
    ({"finding_id_scheme": None}, "finding-id scheme not recorded"),
])
def test_missing_metadata_is_never_guessed(overrides, expected):
    reasons = comparability_reasons(view(**overrides))
    assert any(expected in r for r in reasons), reasons
    assert not compatibility(view(id=2, **overrides), view(id=1)).compatible


@pytest.mark.unit
def test_an_assessment_is_not_compared_with_itself():
    assert not compatibility(view(), view()).compatible


# -- lifecycle ---------------------------------------------------------------------------

pytestmark_db = pytest.mark.integration


@pytestmark_db
def test_the_first_assessment_is_unknown_and_resolves_nothing(migrated_storage):
    first = seed(migrated_storage, 0, ["a", "b"])
    hs = HistoryService(migrated_storage)
    assert hs.process(first) == NO_BASELINE
    assert states(migrated_storage, first) == {"a": "UNKNOWN", "b": "UNKNOWN"}
    assert comparison(migrated_storage, first).reasons == ["no earlier compatible assessment in this history"]


@pytestmark_db
def test_new_persistent_and_resolved(migrated_storage):
    one = seed(migrated_storage, 0, ["a", "b"])
    two = seed(migrated_storage, 1, ["a", "c"])
    HistoryService(migrated_storage).process_pending()
    assert states(migrated_storage, two) == {"a": "PERSISTENT", "b": "RESOLVED", "c": "NEW"}
    stored = comparison(migrated_storage, two)
    assert (stored.status, stored.baseline_deployment_id) == (COMPARED, one)
    assert stored.counts == {"PERSISTENT": 1, "RESOLVED": 1, "NEW": 1}
    b = history(migrated_storage, "b")
    assert (b.state, b.resolved_deployment_id, b.times_resolved) == ("RESOLVED", two, 1)
    assert b.last_seen_deployment_id == one


@pytestmark_db
def test_a_returning_finding_is_recurring_not_new(migrated_storage):
    seed(migrated_storage, 0, ["a"])
    seed(migrated_storage, 1, [])
    back = seed(migrated_storage, 2, ["a"])
    HistoryService(migrated_storage).process_pending()
    assert states(migrated_storage, back) == {"a": "RECURRING"}
    a = history(migrated_storage, "a")
    assert (a.state, a.recurrence_count, a.times_resolved, a.awaiting_recurrence) == ("RECURRING", 1, 1, False)


@pytestmark_db
def test_multiple_resolution_cycles_are_counted(migrated_storage):
    for day, present in enumerate([True, False, True, False, True, True]):
        seed(migrated_storage, day, ["a"] if present else [])
    HistoryService(migrated_storage).process_pending()
    sequence = [state for _, uid, state in sorted(events(migrated_storage))]
    assert sequence == ["UNKNOWN", "RESOLVED", "RECURRING", "RESOLVED", "RECURRING", "PERSISTENT"]
    a = history(migrated_storage, "a")
    assert (a.recurrence_count, a.times_resolved, a.state) == (2, 2, "PERSISTENT")


@pytestmark_db
def test_one_history_row_per_stable_id_with_first_and_last_seen(migrated_storage):
    ids = [seed(migrated_storage, day, ["a"]) for day in range(4)]
    HistoryService(migrated_storage).process_pending()
    a = history(migrated_storage, "a")
    assert (a.first_seen_deployment_id, a.last_seen_deployment_id) == (ids[0], ids[-1])
    assert a.first_seen_at.replace(tzinfo=timezone.utc) == T0
    assert a.rule == "rule-a" and a.data_origin == "REAL"


@pytestmark_db
def test_processing_twice_writes_nothing_new(migrated_storage):
    for day, uids in enumerate([["a", "b"], ["a"], ["a", "c"]]):
        seed(migrated_storage, day, uids)
    hs = HistoryService(migrated_storage)
    assert hs.process_pending() == 3
    before = events(migrated_storage)
    assert hs.process_pending() == 0
    for deployment_id in {d for d, _, _ in before}:
        hs.process(deployment_id)
    assert events(migrated_storage) == before
    with migrated_storage.session_factory() as s:
        assert s.scalar(select(func.count(AssessmentComparison.id))) == 3


@pytestmark_db
def test_an_out_of_order_assessment_rebuilds_its_stream(migrated_storage):
    hs = HistoryService(migrated_storage)
    late_first = seed(migrated_storage, 2, ["a"])
    hs.process(late_first)
    earlier = seed(migrated_storage, 1, ["a", "b"])
    assert hs.process(earlier) == NO_BASELINE
    # Now in timestamp order: earlier (a, b) -> late_first (a).
    assert states(migrated_storage, earlier) == {"a": "UNKNOWN", "b": "UNKNOWN"}
    assert states(migrated_storage, late_first) == {"a": "PERSISTENT", "b": "RESOLVED"}
    assert history(migrated_storage, "a").first_seen_deployment_id == earlier


@pytestmark_db
def test_a_rebuild_reproduces_in_order_processing(migrated_storage):
    for day, uids in enumerate([["a"], [], ["a", "b"], ["b"]]):
        seed(migrated_storage, day, uids)
    hs = HistoryService(migrated_storage)
    hs.process_pending()
    in_order = events(migrated_storage)
    hs.rebuild_stream(("acme/app", "main", "production", "evaluate"))
    assert events(migrated_storage) == in_order


@pytestmark_db
@pytest.mark.parametrize("statuses", [
    {"gitleaks": "SUCCESS", "trivy": "FAILED"},
    {"gitleaks": "SUCCESS", "trivy": "TIMEOUT"},
    {"gitleaks": "FAILED", "trivy": "FAILED"},
])
def test_an_incomplete_assessment_never_resolves_anything(migrated_storage, statuses):
    full = {"gitleaks": "SUCCESS", "trivy": "SUCCESS"}
    one = seed(migrated_storage, 0, ["a", ("TRIVY", "t")], statuses=full)
    two = seed(migrated_storage, 1, ["a", ("TRIVY", "t")], statuses=full)
    gap = seed(migrated_storage, 2, [], statuses=statuses)
    after = seed(migrated_storage, 3, ["a", ("TRIVY", "t")], statuses=full)
    HistoryService(migrated_storage).process_pending()
    assert comparison(migrated_storage, gap).status == NOT_COMPARABLE
    assert states(migrated_storage, gap) == {}
    assert "RESOLVED" not in {state for _, _, state in events(migrated_storage)}
    # The next complete assessment is compared with the last complete one, not the gap.
    assert comparison(migrated_storage, after).baseline_deployment_id == two
    assert states(migrated_storage, after) == {"a": "PERSISTENT", "t": "PERSISTENT"}
    assert one < two


@pytestmark_db
def test_findings_of_an_incomplete_assessment_are_unknown(migrated_storage):
    seed(migrated_storage, 0, ["a"], statuses={"gitleaks": "SUCCESS", "trivy": "SUCCESS"})
    partial = seed(migrated_storage, 1, ["a", "new-looking"], statuses={"gitleaks": "SUCCESS", "trivy": "FAILED"})
    HistoryService(migrated_storage).process_pending()
    assert states(migrated_storage, partial) == {"a": "UNKNOWN", "new-looking": "UNKNOWN"}
    assert "coverage is PARTIAL" in comparison(migrated_storage, partial).reasons[0]


@pytestmark_db
def test_dropping_a_scanner_does_not_resolve_its_findings(migrated_storage):
    seed(migrated_storage, 0, ["a", ("TRIVY", "t")], statuses={"gitleaks": "SUCCESS", "trivy": "SUCCESS"})
    only_gitleaks = seed(migrated_storage, 1, ["a"])
    HistoryService(migrated_storage).process_pending()
    assert comparison(migrated_storage, only_gitleaks).status == NO_BASELINE
    assert states(migrated_storage, only_gitleaks) == {"a": "UNKNOWN"}
    assert history(migrated_storage, "t").state == "UNKNOWN"


@pytestmark_db
@pytest.mark.parametrize("other", [
    {"project": "acme/other"}, {"branch": "release"}, {"environment": "staging"}, {"source": "scan"},
    {"origins": {"gitleaks": "FIXTURE"}}, {"scheme": "v1"},
])
def test_assessments_of_other_streams_are_never_a_baseline(migrated_storage, other):
    seed(migrated_storage, 0, ["a", "b"], **other)
    mine = seed(migrated_storage, 1, ["a"])
    HistoryService(migrated_storage).process_pending()
    assert comparison(migrated_storage, mine).status == NO_BASELINE
    assert "RESOLVED" not in {state for _, _, state in events(migrated_storage)}


@pytestmark_db
@pytest.mark.parametrize("missing", [{"project": None}, {"branch": ""}, {"source": None}, {"record": False},
                                     {"origins": {}}, {"scheme": None}])
def test_rows_with_missing_metadata_are_not_comparable(migrated_storage, missing):
    seed(migrated_storage, 0, ["a"], **missing)
    second = seed(migrated_storage, 1, [], **missing)
    HistoryService(migrated_storage).process_pending()
    assert comparison(migrated_storage, second).status == NOT_COMPARABLE
    assert "RESOLVED" not in {state for _, _, state in events(migrated_storage)}


@pytestmark_db
def test_trivy_package_is_kept_for_the_breakdown(migrated_storage):
    seed(migrated_storage, 0, [("TRIVY", "t")], statuses={"trivy": "SUCCESS"})
    HistoryService(migrated_storage).process_pending()
    assert history(migrated_storage, "t").package == "pkg-t"


# -- transactions, keys and constraints --------------------------------------------------


@pytestmark_db
def test_a_failure_mid_processing_leaves_nothing(migrated_storage, monkeypatch):
    seed(migrated_storage, 0, ["a"])
    second = seed(migrated_storage, 1, ["b"])
    hs = HistoryService(migrated_storage)
    hs.process_pending()
    with migrated_storage.session_factory() as s:
        s.execute(AssessmentComparison.__table__.delete().where(AssessmentComparison.deployment_id == second))
        s.execute(FindingLifecycleEvent.__table__.delete().where(FindingLifecycleEvent.deployment_id == second))
        s.commit()
    before = events(migrated_storage)

    def boom(*_args, **_kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(AssessmentComparison, "__init__", boom)
    with pytest.raises(RuntimeError):
        hs.process(second)
    monkeypatch.undo()
    assert events(migrated_storage) == before and comparison(migrated_storage, second) is None
    assert hs.process(second) == COMPARED


@pytestmark_db
def test_one_comparison_row_per_assessment_is_enforced(migrated_storage):
    first = seed(migrated_storage, 0, [])
    HistoryService(migrated_storage).process(first)
    with migrated_storage.session_factory() as s:
        s.add(AssessmentComparison(deployment_id=first, status=COMPARED, reasons=[], counts={}))
        with pytest.raises(IntegrityError):
            s.commit()


@pytestmark_db
def test_one_event_per_finding_per_assessment_is_enforced(migrated_storage):
    first = seed(migrated_storage, 0, ["a"])
    HistoryService(migrated_storage).process(first)
    with migrated_storage.session_factory() as s:
        s.add(FindingLifecycleEvent(deployment_id=first, tool="GITLEAKS", finding_uid="a", state="NEW", reason=""))
        with pytest.raises(IntegrityError):
            s.commit()


@pytestmark_db
def test_foreign_keys_reject_orphans_and_cascade_on_delete(migrated_storage):
    first = seed(migrated_storage, 0, ["a"])
    HistoryService(migrated_storage).process(first)
    engine = migrated_storage.session_factory.kw["bind"]
    sqlite = engine.dialect.name == "sqlite"
    with engine.connect() as conn:
        if sqlite:
            conn.exec_driver_sql("PRAGMA foreign_keys=ON")
            assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
            conn.commit()
        with pytest.raises(IntegrityError):
            conn.execute(text("INSERT INTO finding_lifecycle_events (deployment_id, tool, finding_uid, state, "
                              "reason) VALUES (999999, 'GITLEAKS', 'x', 'NEW', '')"))
            conn.commit()
        conn.rollback()
        conn.execute(text("DELETE FROM findings WHERE deployment_id = :d"), {"d": first})
        conn.execute(text("DELETE FROM risk_factors WHERE deployment_id = :d"), {"d": first})
        conn.execute(text("DELETE FROM finding_histories WHERE first_seen_deployment_id = :d"), {"d": first})
        conn.execute(text("DELETE FROM deployments WHERE id = :d"), {"d": first})
        conn.commit()
        left = [conn.execute(text(f"SELECT count(*) FROM {t}")).scalar()
                for t in ("finding_lifecycle_events", "assessment_comparisons")]
    assert left == [0, 0]


@pytestmark_db
def test_processing_never_modifies_an_assessment(migrated_storage):
    one = seed(migrated_storage, 0, ["a", "b"])
    two = seed(migrated_storage, 1, ["a"])

    def snapshot():
        with migrated_storage.session_factory() as s:
            deps = [tuple(getattr(d, c.name) for c in Deployment.__table__.columns)
                    for d in s.scalars(select(Deployment).order_by(Deployment.id))]
            found = s.execute(text("SELECT * FROM findings ORDER BY id")).all()
            return deps, [tuple(r) for r in found]

    before = snapshot()
    HistoryService(migrated_storage).process_pending()
    HistoryService(migrated_storage).rebuild_stream(("acme/app", "main", "production", "evaluate"))
    assert snapshot() == before and one < two
