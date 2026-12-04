"""``GET /explanation/{id}`` (Sprint 4).

Rebuilds the stored assessment with :meth:`StorageService.load_assessment` and
passes it to the same explanation and recommendation builders the scan used.
No scanner runs and nothing is re-scored, so the result equals what
``POST /scan`` returned for that deployment, even if the risk settings have
changed since.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.app.api.deployments import DB_DOWN, NOT_FOUND, DeploymentId
from backend.app.api.risk import INCOMPLETE
from backend.app.dependencies import get_deployment_service
from backend.app.schemas.explanations import ExplanationResponse
from backend.app.services.deployment_service import DeploymentService

router = APIRouter(prefix="/explanation", tags=["explanations"])


@router.get(
    "/{deployment_id:int}",
    response_model=ExplanationResponse,
    responses={**NOT_FOUND, **INCOMPLETE, **DB_DOWN},
    summary="The stored explanation and recommendation",
)
def get_explanation(
    deployment_id: int = DeploymentId,
    service: DeploymentService = Depends(get_deployment_service),
) -> ExplanationResponse:
    return ExplanationResponse(**service.get_explanation(deployment_id))
