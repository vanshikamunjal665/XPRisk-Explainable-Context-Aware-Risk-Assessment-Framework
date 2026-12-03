"""Shared response pieces: pagination, errors, and JSON conversion (Sprint 4).

``jsonable`` is the single conversion from the domain's frozen dataclasses and
enums to JSON primitives. ``POST /scan``, ``POST /risk/evaluate`` and
``GET /explanation/{id}`` all go through it, so an explanation has exactly one
JSON shape whether it was computed live or rebuilt from the database.
"""

from __future__ import annotations

import dataclasses
from typing import Any

from pydantic import BaseModel, Field


class ErrorResponse(BaseModel):
    """Body of every 4xx/5xx the XPRisk routers raise."""

    detail: str


class PageInfo(BaseModel):
    total: int = Field(description="Rows matching the filters, across all pages")
    limit: int
    offset: int


def jsonable(value: Any) -> Any:
    """Recursively convert dataclasses, enums, tuples and mappings to JSON primitives."""

    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return jsonable(dataclasses.asdict(value))
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    return value.value if hasattr(value, "value") else value


def outcome_payload(outcome: Any) -> dict[str, Any]:
    """Flatten a :class:`~backend.app.services.scan_service.ScanOutcome`."""

    return {
        "deployment_id": outcome.deployment_id,
        "risk_score": outcome.risk_score,
        "decision": outcome.decision,
        "score_decision": outcome.score_decision,
        "base_score": outcome.base_score,
        "total_raw": outcome.total_raw,
        "finding_count": outcome.finding_count,
        "context": jsonable(outcome.context),
        "statuses": jsonable(outcome.statuses),
        "errors": jsonable(outcome.errors),
        "severity_breakdown": jsonable(outcome.severity_breakdown),
        "category_breakdown": jsonable(outcome.category_breakdown),
        "coverage": jsonable(outcome.coverage),
        "explanation": jsonable(outcome.explanation),
        "recommendation": jsonable(outcome.recommendation),
        "source": outcome.source,
        "data_origins": dict(outcome.data_origins),
    }
