# XPRisk API reference

Phase 13. This is the hand-written companion to the auto-generated OpenAPI docs at
`/docs`; it records the reasoning that a schema cannot.

**Current surface: eighteen endpoints** (Sprint 4 completed Phase 13; the
cross-deployment `GET /findings` search followed; Phase 17 added the eight
read-only `/analytics` endpoints). Every endpoint is in the
generated OpenAPI schema (`/openapi.json`, `/docs`), which
`test_openapi_lists_every_implemented_endpoint` checks path by path.

**Authentication is bearer tokens with `read`/`write` scopes**: `XPRISK_API_TOKEN`
(one full-access token) and/or `XPRISK_API_TOKENS_FILE` (named, scoped, expiring
tokens stored as digests, reloaded without a restart). Every endpoint except
`GET /health` requires one. Without any credential only `APP_ENV` development or
test start, unauthenticated with a warning; `production`, `staging` and anything
else refuse to start. Read [Security](#security) before running the API
anywhere but a developer machine.

| Endpoint | Status | Purpose |
|---|---|---|
| `GET /health` | done | Liveness plus a database reachability probe |
| `POST /scan` | done | Run → normalize → score → explain → persist, returns `deployment_id` |
| `POST /scan/repository` | done | Download a public GitHub repository by URL and assess it with the real scanners |
| `POST /risk/evaluate` | done | Score and persist scanner reports the caller supplies; no scan is run |
| `GET /deployments` | done | Stored assessments, paginated, filtered by environment, decision, branch, source, date |
| `GET /deployments/{id}` | done | One stored assessment, complete |
| `GET /deployments/{id}/findings` | done | A deployment's findings, paginated, filtered by tool, severity, category |
| `GET /risk/{id}` | done | Stored score, both decisions, ranked per-finding contributions |
| `GET /explanation/{id}` | done | Stored explanation and recommendation, rebuilt without rescoring |
| `GET /trends` | done | Stored risk scores over time, by environment and branch |
| `GET /findings` | done | Stored findings across every deployment, paginated, filtered by tool, severity, category, deployment, environment, branch, stable id, rule and date |
| `GET /analytics/overview` | done | Historical summary: comparison status, current lifecycle states, latest assessment |
| `GET /analytics/findings/lifecycle` | done | Current lifecycle state of every tracked finding, with first/last seen, paginated |
| `GET /analytics/findings/new` | done | NEW lifecycle events, newest first, paginated |
| `GET /analytics/findings/resolved` | done | RESOLVED lifecycle events (absent from a complete, compatible later assessment) |
| `GET /analytics/findings/recurring` | done | RECURRING lifecycle events (seen again after being resolved) |
| `GET /analytics/risk-trends` | done | Score, base score, uplift, coverage and a change attributed only between compatible assessments |
| `GET /analytics/scanners` | done | Per-scanner run statuses, lifecycle counts, severity and package/rule breakdowns |
| `GET /analytics/assessments/{id}/comparison` | done | One assessment against its baseline or `?against=` another, or why they cannot be compared |
| `POST /github-assessments` | done | Dispatch the fixed GitHub Actions assessment workflow |
| `GET /github-assessments/{id}` | done | Poll workflow, scanner, and import status |
| `GET /github-assessments/{id}/result` | done | Read the persisted completed assessment result |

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

## `POST /scan/repository`

Assess a **public** GitHub repository by URL. The backend downloads it and runs
the real scanners. This is another way to produce scanner output, not another
pipeline: once the repository is on disk, the assessment is exactly
`ScanService.assess`, with the same normalizer, risk engine, coverage policy,
explanation and storage as `POST /scan`. It is stored with `assessment_source`
`scan`. Implemented in `backend/app/services/repository_scan_service.py`.

```json
{
  "repository_url": "https://github.com/owner/repo",
  "ref": null,
  "context": {"environment": "production", "exposure": "internet-facing", "change_status": "new"},
  "gitleaks": true, "trivy": true, "checkov": true
}
```

`ref` is a branch, tag or commit. When it is omitted, the default branch is
used. The response is the `POST /scan` response plus a `repository` object
(`full_name`, `url`, `ref`, `commit_sha`, `default_branch`, `size_kb`,
`file_count`, `extracted_bytes`, `skipped_entries`, `removed_scanner_configs`). The assessment records
`project` as `owner/repo`, `branch` as the ref, and `commit_id` as the resolved
commit SHA.

How it runs:

1. **URL validation.** Only `https://github.com/<owner>/<repo>` is accepted,
   optionally with `.git` or a trailing `/`. The URL may not contain
   credentials, a port, a query, a fragment or an extra path, and the owner,
   repository and ref names may use only the characters GitHub allows. Anything
   else gets a `422`.
2. **GitHub metadata.** The GitHub API must report the repository as public
   (`403` otherwise, `404` when it is missing). Its size must be within
   `XPRISK_REPO_SCAN_MAX_REPO_MB` (default 100), or the request gets a `413`.
   The ref is resolved to a commit SHA.
3. **Download.** That commit's `.tar.gz` is downloaded from
   `codeload.github.com` into a new temporary directory. The byte cap is
   enforced while streaming, and redirects are not followed. **No `git`
   process runs**, so hooks, submodules, filters and LFS commands in the
   repository cannot execute.
4. **Extraction.** Only regular files and directories are extracted, using
   Python's `data` filter. Symbolic links, hard links, special files and names
   the filesystem cannot hold are skipped and counted. The file count is
   capped at `XPRISK_REPO_SCAN_MAX_FILES` (default 20000) and the extracted
   size at 3 × the repository limit.
5. **Scanning.** Before any scanner runs, scanner configuration that the
   repository ships for itself is deleted from the temporary copy and listed in
   `removed_scanner_configs`. That covers `.gitleaks.toml`, `.gitleaksignore`,
   `.checkov.yaml` and `.checkov.yml`. Gitleaks and Checkov read those files
   from the directory they scan, so leaving them would let a repository
   allow-list its own secrets or skip checks. Inline `#checkov:skip=` comments
   are still honoured by Checkov; the checks they skip are not reported. The
   scanners run as `gitleaks dir`, `trivy fs --scanners vuln`
   and `checkov -d` with `XPRISK_REPO_SCAN_CHECKOV_FRAMEWORKS`. Each scanner
   is limited to `XPRISK_REPO_SCAN_SCANNER_TIMEOUT` seconds (default 300).
   None of the three executes code from the scanned tree. File paths in
   findings are rewritten relative to the repository root.
6. **Cleanup.** The temporary directory is always deleted.

The temporary directory is created under `XPRISK_REPO_SCAN_WORK_DIR` when that
is set, and under the system temporary directory otherwise. On Windows, when the
system temporary directory is on a different drive from the working directory,
the gitignored `reports/repo-scans/` is used instead. Checkov 3.x calls
`os.path.relpath` on every scanned file and fails across drives
(`path is on mount 'C:', start on mount 'D:'`).

The default `XPRISK_REPO_SCAN_MAX_CONCURRENT` of 1 allows one repository scan
at a time. A second concurrent request gets a `429`.

GitHub failures are reported as follows: unreachable or an error response is
`502`, a timeout is `504`, and an exhausted API rate limit is `503`. When
`GITHUB_ACTIONS_TOKEN` is set, it is sent to the API host to raise the rate
limit. It is never sent to `codeload`.

Provenance follows the existing rules. No fixture is ever used. A scanner's
output is labelled `REAL` only when its tool actually ran and completed. A
missing, failing or timed-out scanner is reported in `statuses` and `errors`
with a `201` and counts against coverage, exactly as with `POST /scan`.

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

**`GET /findings`** — stored findings across every deployment. Each item is a
`GET /deployments/{id}/findings` item plus the deployment it belongs to:
`deployment_id`, `deployment_timestamp`, `environment`, `branch` (`null` when
none was recorded) and the deployment's final `decision`. Ordered by
deployment, newest first, then by finding id, so paging is stable. Query
parameters (all optional, combined with AND): `tool`, `severity`, `category`,
`deployment_id`, `environment` and `branch` (the deployment's; exact, and a
deployment stored without a branch never matches), `finding_uid` (the stable
finding id, exact), `rule` (the scanner's own `finding_id`, exact), `since` /
`until` (the *deployment's* time, inclusive ISO 8601; a timestamp without an
offset is UTC), `limit` (1–1000, default 100), `offset`. Because `finding_uid`
is reproducible, filtering on it lists every assessment in which the same
finding was recorded. An unknown `deployment_id` is an empty page, not a `404`:
it is a filter, not a resource.

```json
{
  "items": [
    {
      "id": 41, "finding_uid": "3f9a0c2e7b1d4a65", "tool": "GITLEAKS", "category": "SECRET",
      "severity": "HIGH", "finding_id": "generic-api-key", "resource": null,
      "file": "config/settings.py", "line": 12, "description": "Generic API Key",
      "commit_id": null, "detected_at": null, "metadata": {"data_origin": "FIXTURE"},
      "deployment_id": 2, "deployment_timestamp": "2026-12-03T15:04:11.512000Z",
      "environment": "production", "branch": "main", "decision": "WARNING"
    }
  ],
  "total": 1, "limit": 100, "offset": 0
}
```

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
| `401` | A token is configured and the request has no valid `Authorization: Bearer <token>` header (`missing or invalid API token`, with `WWW-Authenticate: Bearer`). Never on `GET /health` |
| `403` | Also: a valid token without the scope the method needs (`this token lacks the 'write' scope`) |
| `429` | Too many failed authentications from this client; `Retry-After` gives the seconds to wait |
| `404` | Unknown deployment id (`deployment 7 not found`), or a path that does not exist |
| `405` | Wrong method, e.g. `GET /risk/evaluate` |
| `409` | `GET /risk/{id}` or `GET /explanation/{id}` on a row stored before complete records: it cannot be rebuilt, and is not invented |
| `403` | Fixture replay requested while `APP_ENV` is production |
| `422` | Invalid body or query parameter, inverted date range, fixture path outside `fixtures/`, malformed submitted report |
| `500` | An internal fault: `internal error: <ExceptionClass>` (or `assessment failed: ...` on `POST /scan`), never the message |
| `503` | The database is unreachable or not migrated: `database unavailable or not migrated (<ErrorClass>)`, never the URL or SQL. Asserted by `test_reads_report_503_when_the_database_fails` |

`GET /health` still answers `200` with `"database": "unavailable"` in that case.

## Security

This is **bearer-token authentication with scopes**. It is not JWT or OAuth, and
there is no user database: a token is an opaque random string, and the server
holds only its SHA-256 digest (`backend/app/security.py`).

**Credentials** (either or both; no defaults):

| Source | Gives | Rotation |
|---|---|---|
| `XPRISK_API_TOKEN` | One token named `env` with both scopes | Needs a restart |
| `XPRISK_API_TOKENS_FILE` | Named tokens, each with scopes (`read`, `write`) and an optional `expires_at`, stored as SHA-256 digests | Re-read when the file changes: add, rotate and revoke without a restart |

```json
{"tokens": [
  {"name": "dashboard", "sha256": "<64 hex>", "scopes": ["read"], "expires_at": "2027-06-30T00:00:00Z"},
  {"name": "ci",        "sha256": "<64 hex>", "scopes": ["read", "write"]}
]}
```

`python -m backend.app.security new-token --name dashboard --scope read --expires 2027-06-30T00:00:00Z`
prints a new token once (stdout) and the entry to add (stderr). `... hash`
prints the digest of a token read from stdin. A plain-text `token` key,
duplicate names or digests, unknown keys or scopes, and malformed expiry dates
are all refused.

**Startup (fail closed):**

| `APP_ENV` | No credential | Credential configured |
|---|---|---|
| `development`, `dev`, `local`, `test`, `testing` | Runs **unauthenticated**; warning logged and shown in the OpenAPI description | Enforced |
| `production`, `staging`, anything else (typos included) | **Refuses to start** (`ApiTokenRequired`) | Enforced |

A token file that is missing or invalid at startup also stops the application
(`ApiAuthConfigError`), in every environment. If the file becomes unreadable or
invalid later, its tokens stop working until it is fixed, and an error is
logged. The previous set is deliberately not kept, so a botched edit cannot keep
a revoked token alive. `XPRISK_API_TOKEN` is unaffected.

**Per request**, on every endpoint except `GET /health`:

| Response | When |
|---|---|
| `401` + `WWW-Authenticate: Bearer` | Missing header, another scheme, empty, unknown or **expired** token. The body is always `missing or invalid API token`, so a caller cannot tell an expired token from one that never existed |
| `403` | Valid token without the scope: `read` for every `GET`, `write` for `POST /scan` and `POST /risk/evaluate` (`this token lacks the 'write' scope`) |
| `429` + `Retry-After` | The client has failed authentication `XPRISK_AUTH_MAX_FAILURES` times (default 10) within `XPRISK_AUTH_FAILURE_WINDOW_SECONDS` (default 60). Until the window passes it is refused before any token is checked, valid or not. A successful authentication clears the count |

The request never reaches the handler, so a refused write stores nothing.
`/health` stays open for liveness probes, returns no assessment data and is
never rate-limited. `/docs` and `/openapi.json` stay readable, and show the
bearer scheme only when credentials are configured.

- **Constant-time comparison.** The supplied token is hashed with SHA-256 and
  compared with *every* configured digest using `hmac.compare_digest`, without
  stopping at a match. Response time therefore reveals neither which token
  matched, nor how much of a guess was right, nor any token's length.
- **Audit log.** The `xprisk.audit` logger records every decision: `auth ok` at
  INFO and refusals at WARNING. Each entry has the token's **name**, the method,
  the path (never the query string) and the client address. A refusal also gives
  the reason: `missing`, `unknown`, `expired`, `scope` or `rate-limited`. Token
  values and digests are never logged, echoed or put in the OpenAPI schema.
  Route the logger to durable storage if you need a lasting record; the
  application keeps none itself.
- **Clients.** The CLI (`--api-url`, and the in-process application it builds by
  default) and the dashboard send `XPRISK_API_TOKEN` as the bearer header when
  it is set. Give each client its own named token from the file, with only the
  scopes it needs: the dashboard needs `read` plus `write` for its submission
  view, and a CI job that evaluates and reads back needs both. The dashboard
  explains a `401`, `403` or `429`.
- **TLS.** The application does not terminate TLS itself. Tokens are bearer
  credentials and must not cross a network in clear text. Either let uvicorn
  serve HTTPS
  (`python -m uvicorn backend.app.main:app --ssl-keyfile key.pem --ssl-certfile cert.pem`)
  or put a TLS-terminating reverse proxy in front. Behind a proxy, start uvicorn
  with `--proxy-headers --forwarded-allow-ips <proxy address>`. Without it, every
  client appears to come from the proxy's address, and the failure limit then
  applies to all clients together.
- **Limits of the failure limit.** It counts per client address and per
  process, in memory. It resets on restart and is not shared between
  replicas, and an attacker who controls many addresses gets that many
  allowances. A 256-bit random token makes guessing infeasible regardless; the
  limit stops noisy attempts and leaves an audit trail.
- **Fixture paths are confined** to `fixtures/` and disabled in production (above).
- **Live scan targets are not confined.** `gitleaks_target`, `checkov_path`,
  `gitleaks_config` and `trivy_image` are passed to the scanners as given, so a
  token holder can point a scanner at any directory the server can read. That is
  the endpoint's purpose, and the reason the API must never run without a token
  where untrusted clients can reach it.
- **No request size limit or general rate limit** is enforced by the
  application; only failed authentications are limited (above).
  `POST /risk/evaluate` accepts whole scanner reports in memory; put a body-size
  limit in the reverse proxy.
- **Errors are sanitised**: 500 and 503 bodies carry an exception class name,
  never a message, path, URL or SQL.

---

### CORS

Browser JavaScript may call the API only from origins listed in `CORS_ORIGINS`
(comma-separated; default `http://localhost:8501`). A `*` entry is ignored, and
credentials mode is off because authentication is a Bearer header. CORS answers
preflight requests but never replaces the token check: a cross-origin request
without a valid token is still 401. The dashboard calls the API server-side and
needs no CORS entry.

## `GET /health`

```json
{ "status": "healthy", "app": "XPRisk", "environment": "development", "database": "ok" }
```

## GitHub Actions assessments

The dashboard's **Run GitHub Actions Assessment** option dispatches the fixed
`GITHUB_WORKFLOW` in `GITHUB_REPOSITORY`. The backend stores a durable job,
polls the workflow run, verifies its repository, workflow, branch, commit,
correlation ID, and scanner manifests, then imports the four scanner reports
through the same `ScanService.evaluate` path used by `POST /risk/evaluate`.
Polling is safe to repeat; a database claim prevents duplicate imports.

Required Render backend variables:

| Variable | Description |
|---|---|
| `GITHUB_ACTIONS_TOKEN` | Fine-grained token with Actions read/write for the repository (workflow dispatch, run listing and artifact download); never expose this to Streamlit |
| `GITHUB_REPOSITORY` | Fixed `owner/repository` allow-list value |
| `GITHUB_WORKFLOW` | Workflow filename, normally `xprisk.yml` |
| `GITHUB_REF` | Branch/ref to dispatch, normally `main` |
| `DATABASE_URL` | Persistent Render PostgreSQL database; job state must not use ephemeral SQLite |
| `XPRISK_API_TOKEN` or `XPRISK_API_TOKENS_FILE` | Dashboard token with both `read` and `write` scopes |

Run `python -m backend.app.database.init_db` (or the deployment's migration
step) before serving traffic so revision `0006` creates
`github_assessment_jobs`. On GitHub, retain the existing scanner artifacts and
configure the existing Sonar variables/secrets as documented in `docs/ci-cd.md`.
The workflow's `request_id` input is shown in its run name and is written into
each scanner `status.json` through `XPRISK_REQUEST_ID`.

The API endpoints are:

* `POST /github-assessments` — dispatch and return a queued job (`write`).
* `GET /github-assessments/{id}` — poll workflow and import status (`read`).
* `GET /github-assessments/{id}/result` — read the stored job/result without
  polling GitHub (`read`).

GitHub Actions remains asynchronous. Missing, expired, mismatched, or failed
scanner artifacts fail the job and are never treated as clean scans.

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

## Historical analytics (`/analytics`, Phase 17)

Eight read-only `GET` endpoints over the finding lifecycle. They need the `read`
scope when authentication is configured (a `write`-only token is refused with
403), and are checked route by route by `test_analytics_requires_a_valid_read_token`.
The rules, states, storage and limitations are in
[`historical-analytics.md`](historical-analytics.md); in brief:

- Record the project: `"project": "owner/repo"` on `POST /scan` or
  `POST /risk/evaluate` (CLI `--project`, default `GITHUB_REPOSITORY`). Without
  it an assessment is stored but never compared. `GET /deployments` and
  `GET /deployments/{id}` return `project`; `GET /deployments?project=` filters.
- Only complete (FULL coverage), compatible assessments of one
  `(project, branch, environment, source)` history with the same scanners and
  REAL/FIXTURE origin are compared. Anything else is `NOT_COMPARABLE` with its
  reasons, and its findings are `UNKNOWN`.
- Each request first processes stored assessments that have not been processed
  (derived rows only; no assessment changes).
- Pagination: `limit` 1-1000 (default 100), `offset`. Invalid values are 422;
  an unknown assessment in `/analytics/assessments/{id}/comparison` is 404.

```json
GET /analytics/findings/resolved?project=acme/app
{
  "state": "RESOLVED", "total": 1, "limit": 100, "offset": 0, "by_tool": {"GITLEAKS": 1},
  "items": [{
    "deployment_id": 2, "timestamp": "2026-03-02T00:00:00Z", "project": "acme/app", "branch": "main",
    "environment": "staging", "tool": "GITLEAKS", "finding_uid": "xprisk-…", "state": "RESOLVED",
    "data_origin": "REAL", "severity": "HIGH", "category": "SECRET", "rule": "generic-api-key",
    "resource": "app/settings.env", "package": null, "baseline_deployment_id": 1,
    "reason": "absent from complete assessment 2"
  }]
}
```

## What is not here

Stated plainly, because a documented endpoint that does not exist is worse than
an undocumented one — an earlier README revision listed four of these as though
they worked, and every one of them returned `404`.

- **No per-user identity provider.** Tokens are named per client, not tied to
  people: no login, no SSO, JWT or OAuth, no roles beyond the `read` and `write`
  scopes, and no audit store of its own (the `xprisk.audit` log is the record).
  Development and test still run unauthenticated when no credential is set. See
  [Security](#security).
- **No dry-run evaluation.** `POST /risk/evaluate` always persists. Scoring
  without storing is `risk_engine.engine.RiskEngine.assess` in-process.
- **No proof of remediation.** The `/analytics` lifecycle compares scanner output
  between compatible, complete assessments only; RESOLVED does not prove a fix.
  Assessments stored without a `project` (all rows before migration `0005`) are
  never compared. See [`historical-analytics.md`](historical-analytics.md).
- **No request size or rate limiting** of authenticated traffic in the application itself; only failed authentications are limited (429).
- **One CI/CD consumer, in-process.** The CLI (`backend/app/cli.py`, Sprint 6)
  calls `POST /risk/evaluate` (and `GET /risk/{id}`) on the application built in
  its own process, so the GitHub Actions pipeline never exposes the API on a
  port. `--api-url` sends the same requests to a
  running server instead. See [`ci-cd.md`](ci-cd.md).

## Related

- [`risk-model.md`](risk-model.md) — the scoring this endpoint exposes
- [`architecture.md`](architecture.md) — layering and dependency rules
- [`historical-analytics.md`](historical-analytics.md) — finding lifecycle and compatibility rules (Phase 17)
- README §17 — a runnable example request
- `tests/test_scan_endpoint.py` — the contract as executable assertions
