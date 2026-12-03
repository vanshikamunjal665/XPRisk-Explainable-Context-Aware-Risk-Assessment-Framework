"""``POST /scan`` — the end-to-end assessment endpoint (Phase 13).

The first endpoint that exercises the whole pipeline: it runs the selected
scanners, normalizes their output, scores the findings against the supplied
context, explains the result and persists all of it, returning the stored
``deployment_id``.

Two design constraints, both from the architecture:

**Routers hold no business logic.** Every line here is HTTP: validate with a
schema from :mod:`backend.app.schemas`, delegate to
:class:`~backend.app.services.scan_service.ScanService`, return a response model.
The sequence lives in the service so it stays reachable from a script.

**A scanner failure is not an HTTP error.** A missing binary or a crashing tool
is reported inside a 200 response, per tool, in ``statuses`` and ``errors``. A
gate that fails the whole build because Gitleaks is not installed would be
useless in practice, and the service already guarantees a deployment is always
recorded.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import SQLAlchemyError

from backend.app.dependencies import get_scan_service
from backend.app.schemas.common import ErrorResponse, outcome_payload
from backend.app.schemas.scan import ScanRequest, ScanResponse
from backend.app.services.scan_service import FixtureAccessError, ScanService

logger = logging.getLogger(__name__)

router = APIRouter(tags=["scan"])


def _serialize(outcome: object) -> dict:
    """Flatten a :class:`ScanOutcome`; see :func:`backend.app.schemas.common.outcome_payload`."""

    return outcome_payload(outcome)


@router.post(
    "/scan",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        403: {"model": ErrorResponse, "description": "Fixture replay is disabled in production"},
        422: {"model": ErrorResponse, "description": "Invalid body, context or fixture path"},
        500: {"model": ErrorResponse, "description": "Internal error (sanitised)"},
        503: {"model": ErrorResponse, "description": "Database unavailable or not migrated"},
    },
    summary="Run, score, explain and persist one deployment",
)
def create_scan(payload: ScanRequest, service: ScanService = Depends(get_scan_service)) -> ScanResponse:
    """Assess a deployment.

    Returns 201 with the persisted ``deployment_id`` so the caller can read the
    stored result back. A 4xx means the request was malformed; a scanner that
    failed is *not* a 4xx and appears in ``statuses``. A fixture path must
    resolve inside the repository's ``fixtures/`` directory (422 otherwise), and
    fixtures are refused outright when ``APP_ENV`` is production (403).
    """

    try:
        outcome = service.assess(payload.to_scan_request())
    except (FixtureAccessError, SQLAlchemyError):
        raise  # mapped centrally: 403/422 for fixtures, 503 for the database
    except ValueError as exc:
        # An unrecognised context value reaching the engine. The schema should
        # have caught it; this branch exists so a future caller that bypasses the
        # schema gets a 422 rather than a 500.
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - never leak an internal traceback
        logger.exception("scan failed")
        raise HTTPException(
            status_code=500, detail=f"assessment failed: {exc.__class__.__name__}"
        ) from exc

    return ScanResponse(**_serialize(outcome))
