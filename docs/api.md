# XPRisk API reference

Phase 13. This is the hand-written companion to the auto-generated OpenAPI docs at
`/docs`; it records the reasoning that a schema cannot.

**Current surface: nine endpoints** (Sprint 4 completed Phase 13). A
cross-deployment `GET /findings` search is still planned and returns `404`,
which `test_planned_but_unbuilt_routes_return_404` asserts. Every endpoint is in
the generated OpenAPI schema (`/openapi.json`, `/docs`), which
`test_openapi_lists_every_implemented_endpoint` checks path by path.

**The API has no authentication.** Read [Security](#security) before running
it anywhere but a developer machine.

| Endpoint | Status | Purpose |
|---|---|---|
| `GET /health` | done | Liveness plus a database reachability probe |
| `POST /scan` | done | Run → normalize → score → explain → persist, returns `deployment_id` |
| `POST /risk/evaluate` | done | Score and persist scanner reports the caller supplies; no scan is run |
| `GET /deployments` | done | Stored assessments, paginated, filtered by environment, decision, branch, source, date |
| `GET /deployments/{id}` | done | One stored assessment, complete |
| `GET /deployments/{id}/findings` | done | A deployment's findings, paginated, filtered by tool, severity, category |
| `GET /risk/{id}` | done | Stored score, both decisions, ranked per-finding contributions |
| `GET /explanation/{id}` | done | Stored explanation and recommendation, rebuilt without rescoring |
| `GET /trends` | done | Stored risk scores over time, by environment and branch |
| `GET /findings` (all deployments) | planned | Cross-deployment finding search |

---

## `POST /scan`

The only endpoint that runs the whole pipeline. It is the piece that was missing
from the project until Phase 12: before it, every package was individually
reachable but nothing joined them together, so the storage layer was correct and
unreachable.

### Request

```json
{
  "branch": "main",
  "commit_id": "a1b2c3d4",
  "context": {
    "environment": "production",
    "exposure": "internet-facing",
    "change_status": "new"
  },
  "gitleaks": true,
  "trivy": false,
  "checkov": false,
  "sonarqube": false,
  "gitleaks_target": ".",
  "trivy_image": "",
  "checkov_path": ".",
  "checkov_framework": "terraform",
  "fixtures": { "gitleaks": "fixtures/gitleaks/secrets_detected.json" }
}
```

Every scanner defaults to **off**. A request that selects nothing is valid and
produces a real, persisted, zero-finding deployment — but it is **not** a clean
scan: nothing was examined, so its decision is the configured no-coverage
minimum (`BLOCK` by default), never `SAFE`. A clean scan is a scanner that ran
and reported `NO_FINDINGS`. See *Scanner coverage* below.

| Field | Type | Notes |
|---|---|---|
| `context.environment` | `development` \| `staging` \| `production` | Default `development` |
| `context.exposure` | `internal` \| `internet-facing` | Default `internal` |
| `context.change_status` | `new` \| `existing` | Default `new` |
| `branch` | string | Default `""` |
| `commit_id` | string \| null | Stored on the deployment row |
| `fixtures` | object | scanner name → recorded-output path. See below. |

### Why the body is required even though every field has a default

An omitted body is a `422`, not an empty scan. A CI webhook that fired with no
payload would otherwise create a genuine zero-finding deployment several times a
day, and nothing about the result would look wrong. Making the caller state what
it meant is the safer default.

### `fixtures` — and the rule that protects it

`fixtures` replays recorded scanner output instead of executing a tool. It exists
so the test suite and the demonstration are reproducible without Gitleaks,
Trivy or Checkov installed.

**A fixture supplied for a scanner that was not selected is rejected with a
`422`.** The alternative is worse than an error: a caller asks for a real
Trivy scan, XPRisk answers with a JSON file from six months ago, and the score
looks legitimate. `ScanRequest` uses `extra="forbid"` for the same reason — a
typo like `severity` instead of `change_status` is rejected rather than
silently ignored.

**A fixture path must resolve inside the repository's `fixtures/` directory**
(Sprint 4). Before, the path went straight to `Path.read_text`, so any file the
server could read could be opened and the reply showed whether it parsed. Now
the path is resolved (relative paths against the repository root, then `..` and
symlinks followed) and must land on an existing `.json` file under `fixtures/`;
anything else is a `422` and no file is opened. The check is in
`ScanService` (`FixturePolicy`), not only the router, so script callers are
covered too. Asserted by `test_paths_outside_the_fixture_directory_are_refused`.

**Fixtures are refused when `APP_ENV` is `production` (or `prod`)**: a `403`,
whatever the path. A production gate must assess real output; to score a report
produced elsewhere, use `POST /risk/evaluate`. Asserted by
`test_fixtures_are_refused_in_production`.

### Response — `201 Created`

```json
{
  "deployment_id": 1,
  "risk_score": 51.36,
  "decision": "WARNING",
  "score_decision": "WARNING",
  "base_score": 32.1,
  "total_raw": 22.1,
  "finding_count": 2,
  "context": { "environment": "production", "exposure": "internet-facing", "change_status": "new" },
  "statuses": { "gitleaks": "SUCCESS" },
  "errors": [],
  "severity_breakdown": { "HIGH": 1, "CRITICAL": 1 },
  "category_breakdown": { "SECRET": 2 },
  "coverage": { "level": "FULL", "floor": "SAFE", "selected": ["gitleaks"], "completed": ["gitleaks"], "incomplete": [], "...": "scanners, reason, policy" },
  "explanation": { "...": "headline, summary, derivation, contributors, breakdowns, score_decision, coverage" },
  "recommendation": { "...": "action, findings_to_fix, projected_score, score_decision, coverage_actions" }
}
```

`decision` is the **final** decision and is what gets persisted. `score_decision`
is the band the risk score alone maps to. They differ only when scanner coverage
is incomplete.

`201` rather than `200` because the call has a durable effect: `deployment_id`
identifies a row in `deployments`, with its `findings` and `risk_factors`.

The stored record is complete (Sprint 3): besides `risk_score` and `decision`, the
deployment row keeps `score_decision`, `base_score`, `total_raw`, the unrounded
score, `environment`/`exposure`/`change_status`, the risk settings snapshot, the
context uplift and thresholds that were applied, `coverage`, every scanner's
status and error, and the finding id scheme. Each finding keeps its stable id
(`finding_uid`), and each contribution its finding id and position.
`StorageService.load_assessment(deployment_id).explanation()` rebuilds the
`explanation` above from the database alone; `tests/test_assessment_persistence.py`
asserts the two are equal. All rows for one scan are written in a single
transaction. There is no HTTP endpoint to read a stored assessment yet.

Measured, from the request above:

| Field | Value |
|---|---|
| `deployment_id` | 1 |
| `risk_score` / `decision` | 51.36 / WARNING |
| `base_score` | 32.1 (before context uplift) |
| `total_raw` | 22.1 (before normalization to 0-100) |
| `finding_count` | 2 |
| `statuses` | `{"gitleaks": "SUCCESS"}` |
| `explanation.headline` | `Risk score 51.4/100 -> WARNING` |

`base_score` 32.1 → 51.36 is the context model doing its work: the same two
findings score **36.915** in `development/internal`. The dashboard displays that as
`36.9`, because the headline rounds to one decimal while this field does not.
See [`risk-model.md`](risk-model.md) §4.

---

## `POST /risk/evaluate`

Scores scanner reports the caller already has — typically a CI job that ran the
scanners itself — without the server executing a tool or reading a file. Each
report goes through that scanner's own parser, then exactly the path a live
scan's output takes: normalizer, the configured `RiskEngine`, the coverage
policy, the explainability layer, and `StorageService.save_assessment` (one
transaction). It is `ScanService.evaluate`, which shares everything after
collection with `ScanService.assess`; `test_evaluate_and_scan_agree_on_the_same_report`
asserts the two produce the same score, decision, explanation and finding ids
for the same report.

```json
{
  "context": { "environment": "production", "exposure": "internet-facing", "change_status": "new" },
  "branch": "main",
  "commit_id": "9f2c1e7",
  "reports": {
    "gitleaks": { "data_origin": "REAL", "report": [ { "RuleID": "aws-access-key", "File": "app/config.py", "StartLine": 4, "...": "..." } ] },
    "trivy":    { "data_origin": "REAL", "report": { "Results": [ "..." ] }, "target": "registry/app:1.4" }
  },
  "failed_scanners": {
    "checkov": { "status": "TIMEOUT", "error": "checkov timed out after 600s" }
  }
}
```

| Field | Notes |
|---|---|
| `reports.<scanner>.report` | The scanner's JSON output, unchanged. Gitleaks: array of leaks. Trivy: object with `Results`. Checkov: object or array of check reports. SonarQube: an `api/issues/search` response with `issues`. |
| `reports.<scanner>.data_origin` | **Required**, `REAL` or `FIXTURE`. No default: labelling sample data as a real scan is the mistake this field prevents. Stored on every finding (`metadata.data_origin`) and on the deployment (`data_origins`). |
| `failed_scanners.<scanner>` | A scanner that ran but did not complete (`UNAVAILABLE`, `FAILED`, `MALFORMED`, `TIMEOUT`). It counts against coverage exactly like a failed live scanner, so the decision cannot be `SAFE` on partial evidence. |

At least one report or failed scanner is required, and a scanner cannot be both.
**One malformed report rejects the whole request with `422`** — `gitleaks:
malformed report: expected a JSON array of leaks` — and nothing is stored
(`test_a_malformed_report_is_rejected_and_nothing_is_stored`). The response is
`201` with the same body as `POST /scan`, plus `"source": "evaluate"`.
Unlike `fixtures`, this endpoint is allowed in production: it reads no file.

## Reading stored assessments

All read endpoints answer from the database. None runs a scanner, normalizes a
report or computes a score.

**`GET /deployments`** — newest first. Query parameters (all optional, combined
with AND): `environment`, `decision` (final decision), `branch` (exact, as
recorded), `source` (`scan` / `evaluate`), `since` / `until` (inclusive ISO 8601;
a timestamp without an offset is UTC), `limit` (1–200, default 50), `offset`.

```json
{
  "items": [
    {
      "id": 2, "timestamp": "2026-12-03T15:04:11.512000Z", "commit_id": "9f2c1e7", "branch": "main",
      "environment": "production", "exposure": "internet-facing", "change_status": "new",
      "internet_exposed": true, "risk_score": 51.36, "decision": "WARNING", "score_decision": "WARNING",
      "finding_count": 2, "coverage_level": "FULL", "incomplete_scanners": [], "source": "evaluate",
      "complete_record": true
    }
  ],
  "total": 1, "limit": 50, "offset": 0
}
```

`branch` is `null` when none was recorded; it is never inferred.
`complete_record` is `false` for rows stored before Sprint 3, which hold a score
and a decision but not the inputs needed to rebuild them.

**`GET /deployments/{id}`** — the summary plus everything stored: the unrounded
score, `base_score`, `total_raw`, the full context, `coverage`,
`scanner_statuses`, `scanner_errors`, `data_origins`, the `risk_settings`
snapshot, the `score_snapshot` (context uplift, thresholds, breakdowns), the
finding id scheme, and `links` to the findings, risk and explanation resources.

**`GET /deployments/{id}/findings`** — insertion order. `tool`, `severity`,
`category`, `limit` (1–1000, default 100), `offset`. Each item has the stable
`finding_uid` and the scanner's own `finding_id`, location, description and
metadata (including `data_origin`).

**`GET /risk/{id}`** — `risk_score`, `risk_score_unrounded`, `base_score`,
`total_raw`, `score_decision`, `decision`, the context, uplift, thresholds,
distance to the band edges, breakdowns, coverage, the settings snapshot, and
`contributions`: per-finding raw risk ranked highest first, paginated with
`limit` (1–1000, default 50) and `offset`. The contributions are the stored
`risk_factors` rows, and they sum to `total_raw`.

**`GET /explanation/{id}`** — `{deployment_id, decision, score_decision,
explanation, recommendation, reconstructed: true}`. The stored assessment is
rehydrated (`StorageService.load_assessment`) and passed to the same builders
the scan used, so `explanation` and `recommendation` equal what `POST /scan`
returned for that deployment, even after the risk settings change
(`test_the_explanation_equals_the_one_scan_returned`). With the scanner,
normalizer and engine entry points rigged to raise, it still answers
(`test_nothing_is_rerun_or_rescored`).

**`GET /trends`** — stored scores oldest first: `points` (id, timestamp, score,
both decisions, environment, branch, commit), `count`, `total_matching`,
`truncated`, the applied `filters` and a `summary` (min, max, mean, latest
score; decision counts; `points_without_branch`). Filters: `environment`,
`branch`, `since`, `until`, `limit` (1–5000, default 500; the most recent
`limit` points are returned and `truncated` says so). Deployments stored without
a branch report `branch: null` and never match a branch filter.

## Errors

Every error body is `{"detail": "<message>"}`. Mapping is central
(`backend/app/main.py`), so the same failure gets the same status everywhere.

| Status | When |
|---|---|
| `404` | Unknown deployment id (`deployment 7 not found`), or a path that does not exist |
| `405` | Wrong method, e.g. `GET /risk/evaluate` |
| `409` | `GET /risk/{id}` or `GET /explanation/{id}` on a row stored before complete records: it cannot be rebuilt, and is not invented |
| `403` | Fixture replay requested while `APP_ENV` is production |
| `422` | Invalid body or query parameter, inverted date range, fixture path outside `fixtures/`, malformed submitted report |
| `500` | An internal fault: `internal error: <ExceptionClass>` (or `assessment failed: ...` on `POST /scan`), never the message |
| `503` | The database is unreachable or not migrated: `database unavailable or not migrated (<ErrorClass>)`, never the URL or SQL. Asserted by `test_reads_report_503_when_the_database_fails` |

`GET /health` still answers `200` with `"database": "unavailable"` in that case.

## Security

- **No authentication or authorisation.** Every endpoint is open to anyone who
  can reach the port, including `POST /scan` (which runs installed scanners
  against a server-side path or image the caller names) and both write
  endpoints. No API key or token scheme is offered, deliberately: a default
  credential would look secure without being so. The OpenAPI description says
  this, and the application logs a warning at startup when `APP_ENV` is
  production. Run it on localhost or a trusted network, or put it behind a
  reverse proxy that authenticates.
- **Fixture paths are confined** to `fixtures/` and disabled in production (above).
- **Live scan targets are not confined.** `gitleaks_target`, `checkov_path`,
  `gitleaks_config` and `trivy_image` are passed to the scanners as given, so a
  caller can point a scanner at any directory the server can read. That is the
  endpoint's purpose, and the reason the API must not be exposed without
  authentication.
- **No request size limit or rate limit** is enforced by the application.
  `POST /risk/evaluate` accepts whole scanner reports in memory; put a body-size
  limit in the reverse proxy.
- **Errors are sanitised**: 500 and 503 bodies carry an exception class name,
  never a message, path, URL or SQL.

---

## `GET /health`

```json
{ "status": "healthy", "app": "XPRisk", "environment": "development", "database": "ok" }
```

`database` is `"ok"` or `"unavailable"`. It is a reachability probe
(`SELECT 1`), not a deep check.

**Health always returns `200`, even when the database is unreachable.** A
liveness probe that crashes when its dependency is down turns a partial outage
into a total one — the orchestrator restarts a process that was working fine.
The dependency's state is reported in the body, where a caller can act on it.

It lives in `main.py` rather than a router because it must answer even when a
service cannot be constructed. It depends on nothing but the settings object.

---

## Design rules this endpoint follows

**A scanner failure is not an HTTP error.** A missing binary, a non-zero exit or
a malformed report appears inside a `201`, per tool, in `statuses` and `errors`.
A gate that fails the whole pipeline because Gitleaks is not installed would be
unusable in practice, and a deployment row is always created regardless.

**Scanner coverage: failing soft never means failing open.** A scanner failure
is not an HTTP error, but it does affect the decision. Each selected scanner is
classified by `risk_engine/coverage.py`:

| Status | Completed? |
|---|---|
| `SUCCESS`, `NO_FINDINGS` | yes — a clean result is evidence, not a failure |
| `UNAVAILABLE`, `FAILED`, `MALFORMED`, `TIMEOUT`, anything unknown | no |

| Coverage level | Meaning | Minimum decision (default) | Variable |
|---|---|---|---|
| `FULL` | every selected scanner completed | none | — |
| `PARTIAL` | some, not all, completed | `WARNING` | `XPRISK_COVERAGE_PARTIAL_DECISION` |
| `NONE` | none completed, or none selected | `BLOCK` (cannot be `SAFE`) | `XPRISK_COVERAGE_NONE_DECISION` |

The final `decision` is the more restrictive of `score_decision` and that
minimum. The score is never changed. The explanation's headline says when
coverage raised the decision, its derivation gains `coverage` and
`final_decision` steps, and the recommendation lists `coverage_actions` (one per
scanner to restore) ahead of any finding-level remediation. Asserted by
`test_all_scanners_unavailable_is_never_safe`,
`test_selecting_no_scanner_is_never_safe` and
`test_partial_failure_raises_a_safe_score_to_warning`.

**Routers hold no business logic.** `backend/app/api/scan.py` validates,
delegates and returns a response model. The sequence lives in
`ScanService.assess`, so it stays reachable from a script without FastAPI
installed — which is what `run_integration_scenarios.py` and
`xprisk_comparative.py` rely on.

**Schemas are not the ORM.** `backend/app/schemas/scan.py` and
`backend/app/models/models.py` are separate on purpose: the database will change
(new columns, new indexes, a different engine), the API contract is a promise to
clients. A migration must never be able to break a client silently.

**An internal fault is sanitised.** A genuine bug in XPRisk produces a `500`
whose detail is `assessment failed: <ExceptionClass>` — never the message,
which may contain a filesystem path or a fragment of a scanned file. Asserted by
`test_an_internal_bug_becomes_a_sanitised_500`.

**Validation happens twice, on purpose.** The schema rejects a bad context value
with a `422` naming the field; the enums in `risk_engine/context.py` would also
reject it. That is belt-and-braces, not redundancy: the schema is the contract
with clients, the enum is the contract with the risk model.

---

## What is not here

Stated plainly, because a documented endpoint that does not exist is worse than
an undocumented one — an earlier README revision listed four of these as though
they worked, and every one of them returned `404`.

- **No authentication.** See [Security](#security). Real deployment needs it,
  because `POST /scan` executes local tools against a caller-supplied path.
- **No dry-run evaluation.** `POST /risk/evaluate` always persists. Scoring
  without storing is `risk_engine.engine.RiskEngine.assess` in-process.
- **No cross-deployment finding search.** Findings are read per deployment
  (`GET /deployments/{id}/findings`); `GET /findings` is planned.
- **No new-vs-resolved comparison between deployments.** Stable finding ids make
  it possible; the endpoint does not exist yet.
- **No request size or rate limiting** in the application itself.
- **One CI/CD consumer, in-process.** The CLI (`backend/app/cli.py`, Sprint 6)
  calls `POST /risk/evaluate` (and `GET /risk/{id}`) on the application built in
  its own process, so the GitHub Actions pipeline never exposes this
  unauthenticated API on a port. `--api-url` sends the same requests to a
  running server instead. See [`ci-cd.md`](ci-cd.md).

## Related

- [`risk-model.md`](risk-model.md) — the scoring this endpoint exposes
- [`architecture.md`](architecture.md) — layering and dependency rules
- README §17 — a runnable example request
- `tests/test_scan_endpoint.py` — the contract as executable assertions