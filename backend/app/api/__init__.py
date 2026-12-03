"""XPRisk HTTP routers.

Five routers are mounted by :mod:`backend.app.main` (Sprint 4 completed the
Phase 13 design). The cross-deployment ``findings`` router is still planned and
returns ``404``; ``tests/test_backend_app.py`` asserts that so the gap cannot
quietly close. None of these endpoints is authenticated (see ``docs/api.md``).

======================  ==========  ==========================================
Router                  Status      Endpoints
======================  ==========  ==========================================
``scan``                **done**    ``POST /scan``
``deployments``         **done**    ``GET /deployments``, ``GET /deployments/{id}``,
                                    ``GET /deployments/{id}/findings``
``risk``                **done**    ``GET /risk/{deployment_id}``, ``POST /risk/evaluate``
``explanations``        **done**    ``GET /explanation/{deployment_id}``
``trends``              **done**    ``GET /trends``
``findings``            planned     ``GET /findings`` (search across deployments)
======================  ==========  ==========================================

``GET /health`` lives directly in ``main.py`` because it must answer even when
the database or a scanner is unavailable, so it deliberately avoids depending
on any service.

Routers hold no business logic: each validates with a Pydantic schema from
``backend.app.schemas``, delegates to a service (``ScanService`` or
``DeploymentService``, obtained from ``backend.app.dependencies``), and returns a
Pydantic response model. Errors are mapped to status codes centrally in
``main.py``. The pipeline sequence lives in the service, not here,
so it stays reachable from a script. That keeps the risk model testable without a
server.
"""

__all__: list[str] = []