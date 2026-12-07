"""``POST /scan/repository`` — assess a public GitHub repository by URL.

HTTP only, like ``POST /scan``: validate, delegate to
:class:`~backend.app.services.repository_scan_service.RepositoryScanService`,
return the response model. The assessment itself is produced by the existing
:class:`ScanService`, so it is stored and read back exactly like any other.

A scanner that is missing or fails is reported inside a 201, per tool, and
counts against coverage. A repository that cannot be fetched (invalid URL, not
public, too large, GitHub unreachable) is an HTTP error and nothing is stored.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import SQLAlchemyError

from backend.app.dependencies import get_repository_scan_service
from backend.app.schemas.common import ErrorResponse, outcome_payload
from backend.app.schemas.repository_scan import RepositoryScanRequest, RepositoryScanResponse
from backend.app.services.repository_scan_service import RepositoryScanError, RepositoryScanService

logger = logging.getLogger(__name__)

router = APIRouter(tags=["scan"])


@router.post(
    "/scan/repository",
    response_model=RepositoryScanResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        403: {"model": ErrorResponse, "description": "The repository is not public"},
        404: {"model": ErrorResponse, "description": "Repository or ref not found"},
        413: {"model": ErrorResponse, "description": "Repository exceeds the size or file-count limit"},
        422: {"model": ErrorResponse, "description": "Invalid or unsafe repository URL, ref or context"},
        429: {"model": ErrorResponse, "description": "Another repository scan is running"},
        502: {"model": ErrorResponse, "description": "GitHub could not be reached or returned an error"},
        503: {"model": ErrorResponse, "description": "Database unavailable, or GitHub rate limit reached"},
    },
    summary="Download a public GitHub repository and assess it with the real scanners",
)
def scan_repository(
    payload: RepositoryScanRequest,
    service: RepositoryScanService = Depends(get_repository_scan_service),
) -> RepositoryScanResponse:
    try:
        outcome, snapshot = service.scan(payload.to_service_request())
    except RepositoryScanError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    except SQLAlchemyError:
        raise  # mapped centrally to 503
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - never leak an internal traceback
        logger.exception("repository scan failed")
        raise HTTPException(status_code=500, detail=f"repository scan failed: {exc.__class__.__name__}") from exc

    return RepositoryScanResponse(**outcome_payload(outcome), repository=snapshot.to_dict())
