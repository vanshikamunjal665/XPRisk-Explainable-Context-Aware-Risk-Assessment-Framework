"""XPRisk HTTP routers.

Nine routers are mounted by :mod:`backend.app.main`. When an API credential
is configured (``XPRISK_API_TOKEN`` or ``XPRISK_API_TOKENS_FILE``) every one of
them requires ``Authorization: Bearer <token>``; production refuses to start
without one (:mod:`backend.app.security`, ``docs/api.md``,
"Security"). ``GET /health`` is the only open endpoint.

======================  ==========  ==========================================
Router                  Status      Endpoints
======================  ==========  ==========================================
``scan``                **done**    ``POST /scan``
``repository_scan``     **done**    ``POST /scan/repository`` (public GitHub repository by URL)
``deployments``         **done**    ``GET /deployments``, ``GET /deployments/{id}``,
                                    ``GET /deployments/{id}/findings``
``risk``                **done**    ``GET /risk/{deployment_id}``, ``POST /risk/evaluate``
``explanations``        **done**    ``GET /explanation/{deployment_id}``
``trends``              **done**    ``GET /trends``
``findings``            **done**    ``GET /findings`` (search across deployments)
``analytics``           **done**    ``GET /analytics/overview``, ``/analytics/findings/lifecycle``,
                                    ``/analytics/findings/{new,resolved,recurring}``,
                                     ``/analytics/risk-trends``, ``/analytics/scanners``,
                                     ``/analytics/assessments/{id}/comparison`` (Phase 17)
``github_assessments``  **done**    ``POST /github-assessments``, ``GET /github-assessments/{id}``,
                                     ``GET /github-assessments/{id}/result``
======================  ==========  ==========================================

``GET /health`` lives directly in ``main.py`` because it must answer even when
the database or a scanner is unavailable, so it deliberately avoids depending
on any service.

Routers hold no business logic: each validates with a Pydantic schema from
``backend.app.schemas``, delegates to a service (``ScanService``,
``DeploymentService`` or ``AnalyticsService``, obtained from ``backend.app.dependencies``), and returns a
Pydantic response model. Errors are mapped to status codes centrally in
``main.py``. The pipeline sequence lives in the service, not here,
so it stays reachable from a script. That keeps the risk model testable without a
server.
"""

__all__: list[str] = []
