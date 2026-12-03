"""``GET /risk/{id}`` and ``POST /risk/evaluate`` (Sprint 4).

``GET /risk/{id}`` reads the stored score, both decisions and the ranked
per-finding contributions; nothing is recomputed.

``POST /risk/evaluate`` scores scanner reports the caller supplies. It runs no
scanner and reads no file: the reports go through the scanners' own parsers,
the normalizer, the configured ``RiskEngine`` and coverage policy, and are
persisted atomically by the same code path ``POST /scan`` uses
(:meth:`ScanService.evaluate`). A malformed report is a 422 and nothing is
stored.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, status

from backend.app.api.deployments import DB_DOWN, NOT_FOUND, DeploymentId
from backend.app.dependencies import get_deployment_service, get_scan_service
from backend.app.schemas.common import ErrorResponse, outcome_payload
from backend.app.schemas.risk import MAX_CONTRIBUTION_PAGE, EvaluateRiskRequest, RiskResponse
from backend.app.schemas.scan import ScanResponse
from backend.app.services.deployment_service import DeploymentService
from backend.app.services.scan_service import ScanService

router = APIRouter(prefix="/risk", tags=["risk"])

INCOMPLETE = {409: {"model": ErrorResponse, "description": "Stored before complete records; cannot be rebuilt"}}


@router.post(
    "/evaluate",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    responses={422: {"model": ErrorResponse, "description": "Invalid body or malformed report"}, **DB_DOWN},
    summary="Score and persist supplied scanner reports (no scan is run)",
)
def evaluate(payload: EvaluateRiskRequest, service: ScanService = Depends(get_scan_service)) -> ScanResponse:
    outcome = service.evaluate(payload.to_service_request())
    return ScanResponse(**outcome_payload(outcome))


@router.get(
    "/{deployment_id:int}",
    response_model=RiskResponse,
    responses={**NOT_FOUND, **INCOMPLETE, **DB_DOWN},
    summary="Stored risk score, decisions and contributions",
)
def get_risk(
    deployment_id: int = DeploymentId,
    limit: int = Query(50, ge=1, le=MAX_CONTRIBUTION_PAGE, description="Contributions per page"),
    offset: int = Query(0, ge=0),
    service: DeploymentService = Depends(get_deployment_service),
) -> RiskResponse:
    return RiskResponse(**service.get_risk(deployment_id, limit=limit, offset=offset))
