"""Read-side use cases over stored assessments (Sprint 4, Phase 13).

Serves ``GET /deployments``, ``GET /deployments/{id}``,
``GET /deployments/{id}/findings``, ``GET /findings``, ``GET /risk/{id}``,
``GET /explanation/{id}`` and ``GET /trends``.

Everything here is read from the database. Nothing runs a scanner, normalizes a
report or computes a score: ``risk`` and ``explanation`` come from
:meth:`StorageService.load_assessment`, which rehydrates the engine's own
``RiskAssessment`` from stored values, and the explanation is produced by the
same :func:`~explainability.explanation.build_explanation` the scan used. That is
why a stored explanation equals the one returned when the scan ran.

Errors are domain exceptions, mapped to HTTP statuses in one place
(:mod:`backend.app.main`): :class:`DeploymentNotFound` -> 404,
:class:`~backend.app.services.storage_service.IncompleteAssessmentRecord` -> 409,
and any SQLAlchemy error -> 503.
"""

from __future__ import annotations

from datetime import datetime
from statistics import fmean
from typing import Any

from backend.app.services.storage_service import (
    IncompleteAssessmentRecord,
    StorageService,
    as_utc,
)

__all__ = ["DeploymentNotFound", "DeploymentService", "IncompleteAssessmentRecord"]


class DeploymentNotFound(LookupError):
    def __init__(self, deployment_id: int) -> None:
        super().__init__(f"deployment {deployment_id} not found")
        self.deployment_id = deployment_id


def _branch(value: str | None) -> str | None:
    """``""`` is how an unrecorded branch is stored; report it as unknown."""

    return value or None


def _summary(dep: Any) -> dict[str, Any]:
    coverage = dep.coverage or {}
    return {
        "id": dep.id,
        "timestamp": as_utc(dep.timestamp),
        "commit_id": dep.commit_id,
        "branch": _branch(dep.branch),
        "project": dep.project,
        "environment": dep.environment,
        "exposure": dep.exposure,
        "change_status": dep.change_status,
        "internet_exposed": bool(dep.internet_exposed),
        "risk_score": dep.risk_score,
        "decision": dep.decision,
        "score_decision": dep.score_decision,
        "finding_count": dep.finding_count,
        "coverage_level": coverage.get("level"),
        "incomplete_scanners": [s.get("scanner") for s in coverage.get("incomplete", [])],
        "source": dep.assessment_source,
        "complete_record": dep.record_version is not None,
    }


def _finding(row: Any) -> dict[str, Any]:
    return {
        "id": row.id,
        "finding_uid": row.finding_uid,
        "tool": row.tool,
        "category": row.category,
        "severity": row.severity,
        "finding_id": row.finding_id,
        "resource": row.resource,
        "file": row.file,
        "line": row.line,
        "description": row.description,
        "commit_id": row.commit_id,
        "detected_at": row.detected_at,
        "metadata": dict(row.metadata_ or {}),
    }


class DeploymentService:
    def __init__(self, storage: StorageService) -> None:
        self._storage = storage

    # -- deployments -----------------------------------------------------------

    def list_deployments(
        self,
        *,
        environment: str | None = None,
        decision: str | None = None,
        branch: str | None = None,
        source: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
        project: str | None = None,
    ) -> dict[str, Any]:
        rows, total = self._storage.query_deployments(
            environment=environment, decision=decision, branch=branch, source=source, project=project,
            since=since, until=until, limit=limit, offset=offset,
        )
        return {"items": [_summary(d) for d in rows], "total": total, "limit": limit, "offset": offset}

    def _deployment(self, deployment_id: int) -> Any:
        dep = self._storage.get_deployment_summary(deployment_id)
        if dep is None:
            raise DeploymentNotFound(deployment_id)
        return dep

    def get_deployment(self, deployment_id: int) -> dict[str, Any]:
        dep = self._deployment(deployment_id)
        base = f"/deployments/{deployment_id}"
        links = {"self": base, "findings": f"{base}/findings"}
        if dep.record_version is not None:
            links.update({"risk": f"/risk/{deployment_id}", "explanation": f"/explanation/{deployment_id}"})
        return {
            **_summary(dep),
            "risk_score_unrounded": dep.risk_score_unrounded,
            "base_score": dep.base_score,
            "total_raw": dep.total_raw,
            "context": {
                "environment": dep.environment,
                "exposure": dep.exposure,
                "change_status": dep.change_status,
                "internet_exposed": bool(dep.internet_exposed),
            },
            "coverage": dep.coverage,
            "scanner_statuses": dep.scanner_statuses,
            "scanner_errors": dep.scanner_errors,
            "data_origins": dep.data_origins,
            "risk_settings": dep.risk_settings,
            "score_snapshot": dep.score_snapshot,
            "finding_id_scheme": dep.finding_id_scheme,
            "record_version": dep.record_version,
            "links": links,
        }

    def list_findings(
        self,
        deployment_id: int,
        *,
        tool: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        self._deployment(deployment_id)
        rows, total = self._storage.query_findings_page(
            deployment_id, tool=tool, severity=severity, category=category, limit=limit, offset=offset
        )
        return {
            "deployment_id": deployment_id,
            "items": [_finding(r) for r in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def search_findings(self, *, limit: int = 100, offset: int = 0, **filters: Any) -> dict[str, Any]:
        """Stored findings across deployments. An unknown ``deployment_id`` is an empty page, not a 404."""

        rows, total = self._storage.search_findings(limit=limit, offset=offset, **filters)
        return {
            "items": [
                {
                    **_finding(f),
                    "deployment_id": d.id,
                    "deployment_timestamp": as_utc(d.timestamp),
                    "environment": d.environment,
                    "branch": _branch(d.branch),
                    "decision": d.decision,
                }
                for f, d in rows
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    # -- risk and explanation ------------------------------------------------------

    def _stored(self, deployment_id: int) -> Any:
        stored = self._storage.load_assessment(deployment_id)
        if stored is None:
            raise DeploymentNotFound(deployment_id)
        return stored

    def get_risk(self, deployment_id: int, *, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        """The stored score, both decisions and the ranked per-finding contributions."""

        stored = self._stored(deployment_id)
        assessment = stored.assessment
        ranked = assessment.ranked_contributions
        page = ranked[offset: offset + limit]
        return {
            "deployment_id": deployment_id,
            "risk_score": assessment.risk_score,
            "risk_score_unrounded": assessment.risk_score_unrounded,
            "base_score": assessment.base_score,
            "total_raw": assessment.total_raw,
            "score_decision": assessment.decision.value,
            "decision": stored.decision,
            "context": assessment.context.to_dict(),
            "uplift": assessment.uplift.to_dict(),
            "thresholds": assessment.thresholds.to_dict(),
            "distance_to_edges": assessment.distance_to_edges(),
            "severity_breakdown": dict(assessment.severity_breakdown),
            "category_breakdown": dict(assessment.category_breakdown),
            "finding_count": assessment.finding_count,
            "coverage": stored.coverage.to_dict(),
            "settings_snapshot": dict(assessment.settings_snapshot),
            "contributions": {
                "items": [
                    {"rank": offset + i, **c.to_dict()} for i, c in enumerate(page, start=1)
                ],
                "total": len(ranked),
                "limit": limit,
                "offset": offset,
            },
        }

    def get_explanation(self, deployment_id: int) -> dict[str, Any]:
        """The explanation and recommendation rebuilt from stored values only."""

        from backend.app.schemas.common import jsonable

        stored = self._stored(deployment_id)
        return {
            "deployment_id": deployment_id,
            "decision": stored.decision,
            "score_decision": stored.score_decision,
            "explanation": jsonable(stored.explanation()),
            "recommendation": jsonable(stored.recommendation()),
            "reconstructed": True,
        }

    # -- trends ---------------------------------------------------------------------

    def trends(
        self,
        *,
        environment: str | None = None,
        branch: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 500,
    ) -> dict[str, Any]:
        """Stored risk scores over time, oldest first.

        When more deployments match than ``limit``, the most recent ``limit`` are
        returned and ``truncated`` is true. Rows stored without a branch report
        ``branch: null``; filtering by branch only ever matches recorded values.
        """

        rows, total = self._storage.query_deployments(
            environment=environment, branch=branch, since=since, until=until,
            limit=limit, offset=0, newest_first=True,
        )
        rows.reverse()
        points = [
            {
                "deployment_id": d.id,
                "timestamp": as_utc(d.timestamp),
                "risk_score": d.risk_score,
                "decision": d.decision,
                "score_decision": d.score_decision,
                "environment": d.environment,
                "branch": _branch(d.branch),
                "commit_id": d.commit_id,
            }
            for d in rows
        ]
        scores = [p["risk_score"] for p in points if p["risk_score"] is not None]
        decisions: dict[str, int] = {}
        for p in points:
            if p["decision"]:
                decisions[p["decision"]] = decisions.get(p["decision"], 0) + 1
        return {
            "points": points,
            "count": len(points),
            "total_matching": total,
            "truncated": total > len(points),
            "filters": {
                "environment": environment,
                "branch": branch,
                "since": as_utc(since),
                "until": as_utc(until),
            },
            "summary": {
                "min_score": min(scores) if scores else None,
                "max_score": max(scores) if scores else None,
                "mean_score": fmean(scores) if scores else None,
                "latest_score": scores[-1] if scores else None,
                "decisions": decisions,
                "points_without_branch": sum(1 for p in points if p["branch"] is None),
            },
        }
