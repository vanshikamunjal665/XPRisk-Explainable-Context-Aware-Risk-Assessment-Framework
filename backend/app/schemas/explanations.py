"""Schema for ``GET /explanation/{id}`` (Sprint 4)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ExplanationResponse(BaseModel):
    """A stored assessment's explanation and recommendation.

    Rebuilt from the database: no scanner is run and nothing is re-scored. The
    ``explanation`` and ``recommendation`` objects have exactly the shape
    ``POST /scan`` returned for the same assessment.
    """

    deployment_id: int
    decision: str
    score_decision: str
    explanation: dict[str, Any]
    recommendation: dict[str, Any]
    reconstructed: bool = Field(True, description="Always true: built from stored values, not recomputed")
