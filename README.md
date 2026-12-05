# XPRisk

### Explainable Context-Aware Risk Assessment Framework for Secure Cloud-Native CI/CD Pipelines

> Four DevSecOps scanners in. **One** auditable, explainable deployment decision out.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Framework: FastAPI](https://img.shields.io/badge/backend-FastAPI-009688.svg)](https://fastapi.tiangolo.com/)
[![Dashboard: Streamlit](https://img.shields.io/badge/dashboard-Streamlit-FF4B4B.svg)](https://streamlit.io/)

---

## Table of contents

1. [Project overview](#1-project-overview)
2. [Problem statement](#2-problem-statement)
3. [Objectives](#3-objectives)
4. [Architecture](#4-architecture)
5. [Workflow](#5-workflow)
6. [Technology stack](#6-technology-stack)
7. [Repository structure](#7-repository-structure)
8. [Prerequisites](#8-prerequisites)
9. [Installation](#9-installation)
10. [Environment variables](#10-environment-variables)
11. [Database setup](#11-database-setup)
12. [Running the backend](#12-running-the-backend)
13. [Running the dashboard](#13-running-the-dashboard)
14. [Running the scanners](#14-running-the-scanners)
15. [Running the tests](#15-running-the-tests)
16. [Docker setup](#16-docker-setup)
17. [Example workflow](#17-example-workflow)
18. [Project status](#18-project-status)
19. [Security notes](#19-security-notes)
20. [Roadmap](#20-roadmap)

---

## 1. Project overview

Modern cloud-native pipelines already run several security scanners. Trivy finds
vulnerable packages in container images. Checkov finds insecure
infrastructure-as-code. Gitleaks finds committed secrets. SonarQube finds code
quality and security issues in source.

Each is useful alone. Together they produce four disconnected reports, in four
different formats, with four different severity vocabularies, and none of them
answers the only question a release manager actually has:

> **Should I ship this, and why?**

XPRisk is the missing layer. It collects findings from all four tools,
normalizes them into a single canonical schema, analyses the context the code
is being deployed into, computes **one** context-aware risk score between 0 and
100, maps that score onto **SAFE**, **WARNING** or **BLOCK**, and then explains
the decision by attributing the score to the specific findings and context
factors responsible for it.

```
Developer -> GitHub -> CI/CD Pipeline
                          |
        +-----------------+------------------+
        |                 |                  |
    SonarQube          Gitleaks            Trivy
        |                 |                  |
        |              Checkov               |
        +-----------------+------------------+
                          |
                 Finding Collector
                          |
                 Finding Normalizer        <- canonical XPRisk schema
                          |
             PostgreSQL  <-  history
                          |
                  Context Analyzer         <- environment, exposure,
                          |                    change status, category
                  Risk Engine               <- deterministic, 0-100
                          |
                  Explainability            <- derived from real contributions
                          |
              +-----------+-----------+
              |           |           |
            SAFE      WARNING      BLOCK
              |           |           |
              +-----------+-----------+
                          |
                  XPRisk Dashboard
```

## 2. Problem statement

1. **Fragmented visibility.** A pipeline may run four scanners and produce four
   reports. There is no single number, so no single release gate.
2. **Incompatible formats.** Trivy emits CVEs with package versions, Checkov
   emits check IDs with Terraform addresses, Gitleaks emits rule matches with
   file and line, SonarQube emits rule keys with components. None can be
   compared or aggregated directly.
3. **Severity vocabularies do not align.** `CRITICAL..UNKNOWN`, `null`,
   *no severity at all*, and `BLOCKER..INFO`.
4. **No deployment context.** A hardcoded password in a throwaway branch and
   the same password in an internet-facing production service are reported
   identically. Real risk is a function of *what* is wrong **and** *where* it is
   going.
5. **Unexplainable scores.** Existing risk scores are opaque. Once a number is
   published, nobody can reconstruct why it was produced, which makes it
   impossible to contest, audit or improve.

## 3. Objectives

| # | Objective | Where it is delivered |
|---|---|---|
| O1 | Collect findings from Trivy, Checkov, Gitleaks and SonarQube without coupling the framework to any single tool | `scanners/` |
| O2 | Define one **lossless** canonical finding schema for all four tools | `normalizer/` |
| O3 | Model deployment context (environment, exposure, change status, resource category) | `risk_engine/context.py` |
| O4 | Design a **deterministic, configurable, documented** context-aware risk-scoring algorithm | `risk_engine/scoring.py` |
| O5 | Map the score to a configurable SAFE / WARNING / BLOCK recommendation | `risk_engine/thresholds.py` |
| O6 | Generate an explanation **derived from actual contribution values**, never from hardcoded rules | `explainability/` |
| O7 | Persist deployments, findings and contributions so risk can be tracked over time | `backend/app/models/` |
| O8 | Expose everything through a documented REST API and an interactive dashboard | `backend/app/api/`, `dashboard/` |

## 4. Architecture

The dependency rule is strictly one-directional. This is the single most
important structural decision in the project:

```
backend/app  ->  explainability  ->  risk_engine  ->  normalizer
                                                        |
                                                        v
                                                     scanners
```

- Domain packages (`scanners/`, `normalizer/`, `risk_engine/`,
  `explainability/`) **never import FastAPI, SQLAlchemy or Streamlit.** This is
  enforced by a test, not by convention: `tests/test_config.py` walks the AST of
  every module in `risk_engine/` and `normalizer/` and fails the build if any of
  them reads `os.environ` or imports `pydantic_settings`.
- Consequences: the risk model is testable without a server or a database; the
  scanners can be replaced without touching the risk engine.
- The dashboard is an HTTP client of the API (Sprint 5) and imports none of the
  domain packages, so the two are deployable independently.
- The CI pipeline (Sprint 6) reaches the same `POST /risk/evaluate` endpoint
  through `backend/app/cli.py`, and gates deployment on the decision it returns
  ([`docs/ci-cd.md`](docs/ci-cd.md)).

Two further separations are deliberate, and both are specified explicitly:

| Separation | Why |
|---|---|
| Scanner execution vs finding normalization | Parser logic is unit testable without running any security tool. A scanner bug cannot corrupt the risk model. The split is the package boundary `scanners/` vs `normalizer/`. |
| `schemas/` (Pydantic) vs `models/` (SQLAlchemy) | The API contract cannot be changed silently by a database migration. Both are built; `schemas/scan.py` types `POST /scan` without importing anything from `models/`. |

## 5. Workflow

**Target pipeline.** Every step below now runs. The table still marks each step
with the package that implements it, because "done" is a weaker claim than
"reachable from a single call" and that distinction is the whole point of §5.1.

| # | Step | Status |
|---|---|---|
| 1 | A deployment is requested: a commit, a branch, an environment, an exposure flag. | **done** (`POST /scan`, or `ScanService.assess` directly) |
| 2 | The enabled scanners are triggered and a status is recorded per tool (`SUCCESS`, `FAILED`, `UNAVAILABLE`, `SKIPPED`) plus a duration. **One failing tool never fails the scan.** | **done** (`scanners/`) |
| 3 | Each tool's native JSON is converted into canonical `NormalizedFinding` objects, preserving tool-specific fields under `metadata`. | **done** (`normalizer/`) |
| 4 | `storage_service` persists the `Deployment` and its `Finding` rows. | **done** (called by `scan_service`) |
| 5 | `risk_engine` computes per-finding risk, aggregates it, normalizes to 0-100 through a piecewise-linear curve, applies a bounded context uplift, and maps the result through configurable thresholds. | **done** (`risk_engine/`) |
| 6 | Every individual contribution is persisted to `risk_factors`, which is what makes historical explanations reproducible. | **done** (called by `scan_service`) |
| 7 | `explainability` ranks the contributions into a human-readable rationale and actionable remediation. | **done** (`explainability/`) |
| 8 | FastAPI serves the result; Streamlit renders it. | `POST /scan` and `GET /health`; Streamlit reads the engine directly |

### 5.1 `scan_service`: the step that was missing

Until Phase 12, every package above was individually reachable and none of them
were joined together. `StorageService.create_deployment`, `.save_findings` and
`.save_risk_factors` existed and were correct, but the only caller was
`tests/test_storage.py`. The dashboard composed the pipeline in memory and threw
the result away, so `xprisk_dev.db` stayed at zero rows and the *Deployment
history* view was permanently empty — an empty screen that looked like a broken
feature rather than a missing producer.

`backend/app/services/scan_service.py` closes that gap with one method,
`ScanService.assess`, and `backend/app/api/scan.py` exposes it as `POST /scan`:

```python
outcome = ScanService().assess(ScanRequest(
    branch="main",
    environment="production", exposure="internet-facing",
    gitleaks=True,
    fixtures={"gitleaks": "fixtures/gitleaks/secrets_detected.json"},
))
outcome.risk_score, outcome.decision, outcome.deployment_id
# 51.36, 'WARNING', 1
```

The same two findings score **36.915** in `development/internal` and **51.36** in
`production/internet-facing`. The dashboard rounds to one decimal, so it shows
`36.9` and `51.4`; the API returns the exact value.

Three properties are deliberate and tested (`tests/test_scan_endpoint.py`):

- **One failing tool never fails the scan.** Each tool reports its own status. A
  missing binary, a non-zero exit or a malformed report is recorded against that
  tool and the others still contribute. A deployment row is always created, so a
  scan that found nothing is still a fact worth storing. **Failing soft is not
  failing open:** if no selected scanner completed (or none was selected) the
  decision is never `SAFE` — `BLOCK` by default — and partial coverage raises the
  decision to at least `WARNING`. See [`docs/api.md`](docs/api.md), *Scanner
  coverage*.
- **The breakdown is stored, not just the score.** Every contribution goes into
  `risk_factors` as a *raw risk value*, not a share of the total. A share is
  derivable by dividing by `total_raw`; raw risk is not recoverable from a share,
  so it is the one worth keeping — that is what makes a past explanation
  reproducible after the settings change.
- **The whole assessment is stored, atomically (Sprint 3).** The deployment row
  also keeps both decisions, `base_score`, `total_raw`, the full context, the
  risk settings snapshot and scanner coverage; each finding keeps its stable id.
  `StorageService.load_assessment(id)` rebuilds the explanation from the database
  alone, and the tests assert it equals the live one. The deployment, findings
  and risk factors are written in one transaction, so a failed write leaves no
  partial deployment.
- **The request cannot smuggle fixtures past a caller asking for a real scan.** A
  fixture path supplied for a scanner that was not selected is a 422, not a
  silently recorded result.

Since Sprint 5 the dashboard calls the API instead of the engine, so there is
one caller of the scoring function and the number on screen cannot depend on
which view is open. `test_the_api_matches_the_dashboard_for_the_same_findings`
still asserts the dashboard's result equals `POST /scan`'s to the decimal.

## 6. Technology stack

| Component | Technology |
|---|---|
| Programming | Python 3.11+ (developed on 3.12.7) |
| Backend | FastAPI, Pydantic v2, Uvicorn |
| Database | PostgreSQL (SQLAlchemy 2.0 ORM); SQLite fallback for tests |
| Dashboard | Streamlit, Plotly, pandas |
| Container scanning | Trivy |
| IaC scanning | Checkov |
| Secret detection | Gitleaks |
| Static analysis | SonarQube (Web API) |
| Containerization | Docker, Docker Compose |
| Source control | Git, GitHub |
| CI/CD | GitHub Actions |
| Testing | pytest, pytest-cov |
| Configuration | `.env` / environment variables via `pydantic-settings` |

No cloud provider account is required for the local version.

## 7. Repository structure

```
XPRisk-Explainable-Context-Aware-Risk-Assessment-Framework/
├── backend/
│   ├── app/
│   │   ├── main.py               FastAPI application factory
│   │   ├── cli.py                CLI: evaluate reports, CI scan records, deployment gate
│   │   ├── config.py             Typed settings (pydantic-settings)
│   │   ├── api/                  HTTP routers
│   │   │   └── scan.py           POST /scan
│   │   ├── models/               SQLAlchemy ORM models
│   │   │   └── models.py         Deployment, Finding, RiskFactor
│   │   ├── schemas/              Pydantic request/response models
│   │   │   └── scan.py           ScanContext, ScanRequest, ScanResponse
│   │   ├── services/             Orchestration layer
│   │   │   ├── scan_service.py   The end-to-end use case
│   │   │   └── storage_service.py
│   │   └── database/
│   │       ├── database.py       Engine, session factory
│   │       ├── migrations.py     Runs Alembic; adopts pre-Alembic databases
│   │       └── init_db.py        Create / upgrade the schema (Alembic)
│   ├── alembic.ini               Alembic configuration (no URL; uses DATABASE_URL)
│   ├── alembic/versions/         Schema revisions 0001-0004
├── scanners/                     Thin adapters, one per security tool
│   ├── base.py                   ScannerResult, ScannerStatus, safe runner
│   ├── scanner_service.py        Fan-out collector
│   ├── gitleaks_scanner.py
│   ├── trivy_scanner.py
│   ├── checkov_scanner.py
│   └── sonarqube_scanner.py
├── normalizer/
│   ├── models.py                 Canonical XPRiskFinding schema
│   └── normalizer.py             Per-tool parsers + severity mapping
├── risk_engine/                  Research core
│   ├── settings.py               All configurable defaults (no env access)
│   ├── severity.py               Severity + base weights
│   ├── context.py                Context model
│   ├── scoring.py                Scoring algorithm
│   ├── thresholds.py             SAFE / WARNING / BLOCK
│   └── engine.py                 Deterministic orchestration
├── explainability/
│   ├── contributors.py           Rank real contributions
│   ├── explanation.py            Structured explanation payload
│   └── recommendation.py         Actionable remediation
├── dashboard/                    API client only - imports no engine/storage code
│   ├── app.py                    Streamlit entry point and navigation
│   ├── api_client.py             httpx client for the nine API endpoints
│   ├── views/                    Overview, history, findings, risk, explainability, assessment
│   ├── components/               Theme, badges, banners, Plotly charts
│   ├── state.py                  Shared selection, mirrored in the URL
│   ├── service.py                POST /risk/evaluate bodies, REAL/FIXTURE labelling
│   ├── transforms.py             Pure formatting of API responses
│   └── requirements.txt
├── tools/                        Helper scripts
│   ├── ci/scan.sh                Runs one scanner in CI and records its status
│   ├── wait_for_api.py           Waits for the API's /health (demo.cmd)
│   ├── regenerate_fixtures.py    Checkov fixtures from a real run
│   └── regenerate_trivy_fixtures.py
├── run_integration_scenarios.py  Prints actual outcomes for the six scenarios
├── xprisk_comparative.py         Comparative study harness
├── xprisk_performance.py         Performance measurement harness (Phase 20)
├── demo.cmd                      Demo launcher: pre-flight, tests, scenarios, dashboard
├── demo-app/                     The application XPRisk scans
│   ├── app/                      Flask app (clean baseline)
│   │   ├── main.py               App factory + entry point
│   │   ├── config.py             Settings from the environment
│   │   ├── api/                  HTTP layer: health.py, routes.py
│   │   ├── services/             Pure business logic
│   │   └── requirements.txt
│   ├── Dockerfile
│   ├── docker-compose.yml
│   └── README.md
├── infrastructure/
│   └── terraform/
│       ├── main.tf               Intentionally insecure IaC for Checkov
│       └── main.tf.example-vars  Placeholder values only
├── fixtures/                     Labelled fixture data (see fixtures/README.md)
├── tests/                        pytest suite
├── reports/                      Generated output (git-ignored), except the committed
│                                 comparative_study_results.json and performance_results.json
├── docs/                         Index: docs/README.md
│   ├── risk-model.md             Risk-scoring methodology + rationale
│   ├── calibration-methodology.md  Phase 19 protocol and research limitations
│   ├── performance.md            Phase 20 measurements
│   └── security.md               Security controls end to end
├── docker/                       Docker assets for XPRisk itself
├── .github/workflows/xprisk.yml  CI/CD pipeline and deployment gate (docs/ci-cd.md)
├── conftest.py                   Puts repo root on sys.path for pytest
├── pyproject.toml                pytest / coverage configuration
├── requirements.txt              Everything
├── requirements-dev.txt          Backend + dashboard + test tooling
├── .env.example
├── .gitignore
├── LICENSE
└── README.md
```

## 8. Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Python | 3.11 or newer | Developed and verified on 3.12.7 |
| Git | any recent | Already installed |
| PostgreSQL | 14 or newer | Optional for tests; required for the real target |
| Docker Desktop | any recent | Needed for the demo image, Trivy image scans, SonarQube |
| Trivy | any recent | Optional; Docker fallback provided |
| Checkov | any recent | Optional; Docker fallback provided |
| Gitleaks | any recent | Optional; Docker fallback provided |
| SonarQube | 9.x or newer | Optional; Docker fallback provided |

Check what is already available:

```powershell
python --version
docker --version
```

## 9. Installation

Windows, PowerShell. All commands are run from the repository root.

```powershell
# 1. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# If PowerShell blocks the activation script, allow it for the current user:
#   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser

# 2. Install all dependencies
pip install --upgrade pip
pip install -r requirements.txt

# 3. Create your local environment file
Copy-Item .env.example .env
```

<details>
<summary>If <code>pip install</code> hangs or fails with <code>access violation</code></summary>

On some Windows machines `pip` stalls during TLS and reports:

```
WARNING: Retrying ... after connection broken by
'ProtocolError('Connection aborted.', OSError('exception: access violation writing 0x48'))': /simple/<package>/
```

and eventually exits with `0xC0000142` (`STATUS_DLL_INIT_FAILED`). Plain HTTPS
from the same interpreter still works, so this is specific to pip's own TLS
path, not a network outage.

Disabling certificate verification for PyPI resolves it:

```powershell
pip install --trusted-host pypi.org --trusted-host files.pythonhosted.org -r requirements.txt
```

This is a workaround for a broken local TLS stack, not a recommendation. If
pip works normally on your machine, use the plain command above.

</details>

Verify the install:

```powershell
python -c "import fastapi, sqlalchemy, streamlit, plotly, pytest; print('dependencies OK')"
```

On macOS or Linux the activation command is `source .venv/bin/activate`.

## 10. Environment variables

Configuration is read from the environment, with `.env` loaded automatically.
**`.env` is git-ignored. Never commit a real credential.**

`.env.example` documents every variable. The groups are:

| Group | Prefix | Purpose |
|---|---|---|
| Application | `APP_*`, `LOG_LEVEL`, `API_*`, `CORS_ORIGINS` | Runtime behaviour |
| API access | `XPRISK_API_TOKEN`, `XPRISK_API_TOKENS_FILE`, `XPRISK_AUTH_*` | Bearer tokens with `read`/`write` scopes. At least one is required unless `APP_ENV` is development or test (startup fails otherwise). `XPRISK_API_TOKEN` is also read by the CLI and dashboard (§17) |
| Database | `DATABASE_URL`, `POSTGRES_*` | Connection |
| Orchestration | `SCANNERS_ENABLED`, `SCAN_TIMEOUT_SECONDS`, `ALLOW_FIXTURE_FALLBACK` | Scan behaviour |
| Per tool | `TRIVY_*`, `CHECKOV_*`, `GITLEAKS_*`, `SONARQUBE_*` | Tool configuration |
| Risk model | `XPRISK_*` (except the API access ones) | Weights, multipliers, anchors, thresholds |

The risk-model `XPRISK_*` variables mirror the defaults in `risk_engine/settings.py`.
They exist so the comparative study (severity-only vs severity+count vs
context-aware) can be run by changing configuration alone, with no code edits.

### About `ALLOW_FIXTURE_FALLBACK`

Default `false`. When a scanner executable is missing, XPRisk records that tool
as `UNAVAILABLE`, continues with the remaining tools, and tells you so. When set
to `true`, a missing tool falls back to labelled data from `fixtures/`.

Fixture-derived findings are tagged `"data_origin": "FIXTURE"` in their
metadata, and fixture files are never presented as real scanner output. See
[`fixtures/README.md`](fixtures/README.md).

## 11. Database setup

The project targets PostgreSQL. For development and for the automated tests,
SQLite is supported as a zero-setup fallback.

**Option A - SQLite (zero setup, default in `.env.example`)**

```powershell
# Leave DATABASE_URL=sqlite:///./xprisk_dev.db, then:
python -m backend.app.database.init_db
```

`init_db` runs the Alembic migrations in `backend/alembic/versions`. The
application never creates or alters tables on its own, so run it once after
cloning and again after pulling a change that adds a migration.

**Option B - PostgreSQL (recommended, matches the target architecture)**

```powershell
# 1. Start PostgreSQL (Docker is the quickest route)
docker run -d --name xprisk-postgres `
  -e POSTGRES_USER=xprisk `
  -e POSTGRES_PASSWORD=xprisk_dev_password `
  -e POSTGRES_DB=xprisk `
  -p 5432:5432 postgres:16-alpine

# 2. Point XPRisk at it in .env
#    DATABASE_URL=postgresql+psycopg2://xprisk:xprisk_dev_password@localhost:5432/xprisk

# 3. Create the schema
python -m backend.app.database.init_db
```

A plain `postgresql://` URL works too; XPRisk pins it to psycopg2, because
SQLAlchemy 2.1 would otherwise default to psycopg 3, which is not installed.

**Migrations (Alembic)**

The schema is owned by the revisions in `backend/alembic/versions`, not by
`create_all`. Both commands below are idempotent and target `DATABASE_URL`:

```powershell
python -m backend.app.database.init_db                  # create or upgrade to the latest revision
python -m alembic -c backend/alembic.ini current        # show the applied revision
python -m alembic -c backend/alembic.ini history        # list revisions
python -m alembic -c backend/alembic.ini -x url=postgresql://... upgrade head   # one-off target
```

| Revision | Adds |
|---|---|
| `0001` | `deployments`, `findings`, `risk_factors` exactly as the pre-Alembic `create_all` built them |
| `0002` | Complete assessment records: both decisions, all scores, full context, settings snapshot, scanner coverage/statuses/errors, stable finding ids, contribution order |
| `0003` | `assessment_source` (`scan` / `evaluate`) and per-scanner `data_origins` (`REAL` / `FIXTURE`) |
| `0004` | Indexes on deployment `timestamp`, `branch`, `environment` and finding `finding_id`, for the history, trends and `GET /findings` filters. No column or data change |
| `0005` | Historical analytics (Phase 17): nullable `deployments.project` plus a stream index, and three derived tables: `assessment_comparisons`, append-only `finding_lifecycle_events`, `finding_histories`. No existing column or row changes; existing rows keep `project = NULL` and are never compared ([`docs/historical-analytics.md`](docs/historical-analytics.md)) |

**Upgrading an existing database.** A database created before Alembic (for
example an existing `xprisk_dev.db`) has the tables but no `alembic_version`.
`init_db` recognises its columns, stamps it at `0001` and upgrades it in place:
no row is copied, rewritten or deleted. Rows stored before `0002` keep their
score and decision but were never given their context, settings or coverage, so
they are marked `record_version = NULL` and cannot be rebuilt into a full
explanation; the storage layer refuses rather than inventing those inputs. Back
the file up first if it matters to you. If the existing tables match no known
revision, `init_db` stops with an error instead of guessing.

## 12. Running the backend

```powershell
.\.venv\Scripts\Activate.ps1
python -m uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

Use `python -m uvicorn` rather than bare `uvicorn`: the repository root must be
on `sys.path` so that `backend.app` can import the root-level domain packages
(`risk_engine`, `normalizer`, `scanners`, `explainability`).

With no credential (`XPRISK_API_TOKEN` or `XPRISK_API_TOKENS_FILE`) the API runs
unauthenticated, with a warning, only when `APP_ENV` is development or test; any
other `APP_ENV` refuses to start. The application does not terminate TLS: add
`--ssl-keyfile`/`--ssl-certfile`, or put a TLS proxy in front (and then pass
`--proxy-headers --forwarded-allow-ips <proxy>`). See §17 and `docs/api.md`,
*Security*.

Then open:

| URL | Description |
|---|---|
| <http://127.0.0.1:8000/health> | Backend health |
| <http://127.0.0.1:8000/docs> | Interactive Swagger UI |
| <http://127.0.0.1:8000/redoc> | ReDoc reference |

## 13. Running the dashboard

One command runs the whole demonstration — pre-flight, test suite, controlled
scenarios, then the API and the dashboard:

```powershell
.\demo.cmd              # full demo
.\demo.cmd check        # everything except the API and dashboard
```

It needs no PostgreSQL, no Docker and no installed security tool. The dashboard
is an HTTP client of the API (Sprint 5), so `demo.cmd` migrates the SQLite
database, starts the API on port 8000 and waits for `/health` before starting
Streamlit.

Or run the pieces yourself:

```powershell
.\.venv\Scripts\python.exe -m backend.app.database.init_db
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --port 8000
.\.venv\Scripts\streamlit.exe run dashboard/app.py      # in a second terminal
```

Open <http://127.0.0.1:8501>. `XPRISK_API_URL` points the dashboard at another
API (default `http://127.0.0.1:8000`; `XPRISK_API_TIMEOUT` sets the request
timeout in seconds). If the API was started with `XPRISK_API_TOKEN`, start the
dashboard with the same variable; it sends it as a bearer header, and a `401`
tells you it is missing. Without a token outside production the API is
unauthenticated, so keep both on localhost or a trusted network.
`.streamlit/config.toml` binds Streamlit to `127.0.0.1` and sets
the theme, whose blue accent keeps red, amber and green reserved for BLOCK,
WARNING and SAFE.

### Views

| View | Reads | Shows |
|---|---|---|
| Overview | `GET /deployments`, `GET /trends`, `GET /health` | Total assessments, SAFE/WARNING/BLOCK counts, latest score, risk trend with threshold bands, scanner coverage and the scanners that failed most |
| Deployment History | `GET /deployments`, `GET /trends` | Filters by environment, decision, branch and date; score history; select an assessment to see its provenance, findings and explanation |
| Findings Explorer | `GET /deployments/{id}/findings` | Server-side filters (scanner, severity, category) and pagination; finding ids, rule/CVE, target, description, scanner-supplied remediation and reference links, REAL/FIXTURE origin |
| Risk Analysis | `GET /risk/{id}` | Score, score band and final decision, base score, context uplift (and whether the cap bound), thresholds, coverage, ranked contributions |
| Explainability | `GET /explanation/{id}` | The stored headline, reasons for the decision, recommended action, coverage actions, findings to fix, summary and derivation steps — rebuilt by the API, never by the dashboard |
| Historical Analytics | `GET /analytics/*` | Finding lifecycle (NEW, PERSISTENT, RESOLVED, RECURRING, UNKNOWN) with first/last seen, risk trends whose changes are labelled only between compatible assessments, per-scanner history, and assessment comparison that explains incompatibility (Phase 17) |
| New Assessment | `POST /risk/evaluate` or `POST /github-assessments` | Submit a recorded preset, upload scanner JSON, or dispatch the fixed GitHub Actions workflow; shows score, decision, coverage and explanation |

The selected view and deployment are in the URL (`?view=risk&deployment=7`), so
any screen can be bookmarked.

**REAL vs FIXTURE.** Presets replay `fixtures/` and are always sent as FIXTURE;
the form offers no way to change that. Uploaded reports have no default origin,
and a report identical to a repository fixture is refused as REAL (an empty
report, which is what a clean Gitleaks run prints, is exempt). Every result and
every stored assessment carries a banner computed from the API's own
`data_origins`: *FIXTURE DATA - not a live scan*, *REAL scanner output* (saying
whether it was declared by the submitter or produced by a live run), or *MIXED*.

### Suggested demo order

1. **New Assessment** → preset **Secrets only**, development / internal →
   **Run assessment** → 36.9 WARNING, labelled FIXTURE.
2. Change only the context to production / internet-facing, run again → **51.4
   WARNING**. Same two findings, different score. That single comparison is the
   contribution the project claims.
3. **Explainability** — the derivation steps, each contributor's share of the
   total, and the context cap binding at 1.6.
4. **Risk Analysis** — the context table shows the cap explicitly; the two
   decisions show when coverage, not the score, set the outcome.
5. **Deployment History** and **Overview** — both runs are stored; the trend
   shows them against the SAFE/WARNING/BLOCK bands.
6. Only then submit a full-scan preset. Both large presets saturate at 100.0 /
   BLOCK; Risk Analysis warns about it. Say so out loud rather than letting the
   panel discover it.

No dashboard value is computed by the dashboard: every score, decision and
explanation is what the API returned, and the explanation of a stored assessment
is reconstructed by the API from stored values without rescoring.

## 14. Running the scanners

> **In CI** the scanners are run by `.github/workflows/xprisk.yml` (Sprint 6):
> pinned, checksum-verified versions, each under a time limit, and each result
> recorded even when the scanner fails. The CLI then evaluates the reports and
> the gate enforces the decision. Exit codes: 0 SAFE, 10 WARNING, 20 BLOCK,
> 3 operational error. See [`docs/ci-cd.md`](docs/ci-cd.md), including the
> repository settings the owner must configure for WARNING approval.
>
> ```bash
> python -m backend.app.cli evaluate --report gitleaks=gitleaks.json --report trivy=trivy.json >   --data-origin REAL --environment production --exposure internet-facing --output xprisk-assessment.json
> ```

XPRisk drives the scanners itself. You do not need to run them by hand.

**Verify which tools XPRisk can actually see:**

```powershell
.\.venv\Scripts\python.exe -c "from scanners.base import _locate_executable as f; print({t: f(t) for t in ('checkov','trivy','gitleaks')})"
```

A path means the tool was found; `None` means it is not installed and that
scanner will report `UNAVAILABLE`. On the development machine this currently
prints only `checkov`, because Trivy and Gitleaks were installed as standalone
binaries rather than into the virtual environment.

**Activation is not required.** `.\.venv\Scripts\python.exe <script>` does not
put `.venv\Scripts` on `PATH`, so a tool installed into the virtual environment
would normally be invisible and its findings silently dropped. The adapters
search the running interpreter's own `Scripts` directory as well as `PATH`
(`scanners.base._locate_executable`), which is why the check above is the
reliable test. Verified: with `.venv\Scripts` removed from `PATH`, Checkov
still returns its 24 real findings.

**A tool that is not installed is not a crash.** It is reported as
`UNAVAILABLE` with a captured error, and the remaining tools still contribute
to the assessment. Every scanner adapter also supports Docker execution, which
is the fallback when a host install is not possible — see
[`docker/README.md`](docker/README.md).

SonarQube configuration (never hardcode a token):

```powershell
# .env
SONARQUBE_URL=http://localhost:9000
SONARQUBE_PROJECT_KEY=xprisk-demo-app
SONARQUBE_TOKEN=<generated from SonarQube: My Account -> Security -> Generate Token>
```

## 15. Running the tests

```powershell
.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q

# a single module, verbose
.\.venv\Scripts\python.exe -m pytest tests/test_risk_engine.py -v

# with coverage
.\.venv\Scripts\python.exe -m pytest --cov
```

The suite runs against isolated temporary databases and uses labelled fixture
data, so it passes **without** PostgreSQL, Docker or any security tool
installed. Every scanner adapter is tested against a recorded report with
`subprocess` mocked; `tests/test_scanners.py` never invokes a real tool.

### Selecting tests by category

Every test is exactly one of `unit` or `integration`; `contract`, `fixture` and
`slow` are added on top. The markers are declared in `pyproject.toml`
(`--strict-markers` rejects any other name).

| Marker | Meaning | Command |
|---|---|---|
| `unit` | In-process, no database, no HTTP application, no child process; collaborators stubbed | `pytest -m unit` |
| `integration` | Goes through a database (SQLite file or PostgreSQL), the FastAPI application, a child process (bash, `scan.sh`, alembic, `python -m`), or the CLI evaluate path | `pytest -m integration` |
| `contract` | A parser or normalizer checked against real recorded Trivy, Gitleaks or Checkov output (not SonarQube, whose fixtures are invented) | `pytest -m contract` |
| `fixture` | Feeds data from `fixtures/` into the code under test: directly, through a module constant, or through a fixture path the code reads. Tests that only check fixture-path policy (refusals, resolution) are not tagged | `pytest -m fixture` |
| `slow` | Measured at two seconds or more | `pytest -m slow` |

Markers combine as boolean expressions:

```powershell
.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q -m "unit and not slow"   # quick feedback loop
.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q -m "integration"         # API, databases, CLI, workflow scripts
.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q -m "contract or fixture" # everything that reads fixtures/
```

`tests/test_pyproject_markers.py` keeps this honest: every marker must select at
least one test, every `-m` command documented here must select something, no
test may be both `unit` and `integration` or neither, and every test
parametrized over a database backend must be `integration`.

### PostgreSQL cases

The database tests (`tests/test_migrations.py`, `tests/test_assessment_persistence.py`,
`tests/test_api_deployments.py` and others using the `database_url` fixture) run
once on SQLite and once on PostgreSQL. The PostgreSQL case is **skipped** unless
`XPRISK_TEST_POSTGRES_URL` names a server the tests may create databases on:

```powershell
$env:XPRISK_TEST_POSTGRES_URL = "postgresql://postgres:secret@127.0.0.1:5432/postgres"
.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q -m integration
```

Each test creates its own `xprisk_test_<random>` database and drops it
afterwards, so tests never share state and never touch the database named in the
URL. In GitHub Actions the `tests` job starts a PostgreSQL 16 service and sets
`XPRISK_REQUIRE_POSTGRES_TESTS=1`, which turns a missing URL into a failure
rather than a skip, so the PostgreSQL cases cannot silently stop running there.

### Historical analytics tests (Phase 17)

| File | Covers |
|---|---|
| `tests/test_finding_lifecycle.py` | Compatibility rules as pure functions (project, branch, environment, source, REAL vs FIXTURE, scanner scope, failed scanner, PARTIAL/NONE, missing metadata, finding-id scheme); lifecycle on SQLite and PostgreSQL: first assessment UNKNOWN, NEW/PERSISTENT/RESOLVED, RECURRING and repeated cycles, stable ids, duplicate processing, out-of-order rebuild, incomplete assessments never resolving, rollback, unique keys, foreign keys, assessments never modified |
| `tests/test_api_analytics.py` | Every `/analytics` endpoint end to end through `POST /risk/evaluate`: empty history, resolution and recurrence, no project, failed scanner, REAL vs FIXTURE, context change, branches, lifecycle failure not losing the assessment, comparison (stored, requested, incompatible), pagination, filters, 18 invalid-parameter cases, constant query count, and read-scope authentication on every route |
| `tests/test_migrations.py` | `0005` from `0004` with existing history: rows unchanged, `project` NULL, old rows NOT_COMPARABLE, downgrade drops only the derived tables |
| `tests/test_dashboard.py` | The Historical Analytics view: client routing, every section, empty states, API errors, comparison explaining incompatibility, and labels matching the API's state values |

## 16. Docker setup

### Dockerizing the demo application

```powershell
cd demo-app
docker build -t xprisk-demo-app:latest .
docker run --rm -p 5000:5000 xprisk-demo-app:latest
curl.exe http://127.0.0.1:5000/health

# or
docker compose up --build
```

The image is hardened: a multi-stage build on Chainguard's Python images pinned
by digest, a runtime with no shell, package manager, pip or setuptools, the
unprivileged uid 65532, a `HEALTHCHECK` that uses the bundled interpreter, and a
read-only filesystem with `no-new-privileges` under Compose. It is CI's default
scan target (`app` scenario); see [`docs/security.md`](docs/security.md) §7.
The runtime has no shell, so `docker exec ... sh` does not work; use
`docker logs` and the `/health` endpoints.

### Validating the demo infrastructure

```powershell
terraform -chdir=infrastructure/terraform init -backend=false
terraform -chdir=infrastructure/terraform validate
terraform -chdir=infrastructure/terraform fmt -check
```

Never run `terraform apply` against `infrastructure/`: it is intentionally
insecure and exists only as a Checkov test case.

### Running XPRisk under Docker Compose

Containerizing the XPRisk backend, dashboard and PostgreSQL is **Phase 21** of
the project plan and is not part of the current scope. See
[`docker/README.md`](docker/README.md) for what is planned and for the
per-scanner Docker invocations that already work.

## 17. Example workflow

Ten endpoints exist (Phase 13); [`docs/api.md`](docs/api.md) is the reference.

**Authentication** is bearer tokens with scopes. It is not JWT or OAuth, and
there are no user accounts. There are no default credentials:

| Credential | What it is |
|---|---|
| `XPRISK_API_TOKEN` | One token (name `env`) with both scopes; changing it needs a restart |
| `XPRISK_API_TOKENS_FILE` | Named tokens stored as SHA-256 digests, each with `read`/`write` scopes and an optional expiry. Reloaded when the file changes, so you rotate and revoke without a restart |

| `APP_ENV` | No credential | Credential set |
|---|---|---|
| `development`, `test` | Runs **unauthenticated**, with a startup warning | Required on every endpoint except `GET /health` |
| `production`, `staging`, anything else | The API **refuses to start** | Required on every endpoint except `GET /health` |

A missing, unknown or expired token is a `401`, a token without the needed scope
(`read` for GET, `write` for POST) a `403`, and repeated failures from one
client a `429`. Matching is constant-time, and every decision goes to the
`xprisk.audit` log with the token's *name*, never its value. The CLI and the
dashboard send `XPRISK_API_TOKEN` when it is set. Create a named token with:

```powershell
.\.venv\Scripts\python.exe -m backend.app.security new-token --name dashboard --scope read --scope write --expires 2027-06-30T00:00:00Z
```

It prints the token once and the JSON entry to add to the file. See
`docs/api.md`, *Security*, for the file format, TLS and the limits of this model.

```powershell
$env:XPRISK_API_TOKEN = .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --port 8000
```

The examples below omit the header for brevity. With a token set, add
`-Headers @{ Authorization = "Bearer $env:XPRISK_API_TOKEN" }` to each
`Invoke-RestMethod` call.

Then, from another terminal:

```powershell
# Replays recorded Gitleaks output, scores it, explains it and stores it.
# The response carries the persisted deployment_id.
$body = @{
  branch    = "main"
  commit_id = "a1b2c3d4"
  context   = @{ environment = "production"; exposure = "internet-facing"; change_status = "new" }
  gitleaks  = $true
  fixtures  = @{ gitleaks = "fixtures/gitleaks/secrets_detected.json" }
}
Invoke-RestMethod -Uri http://127.0.0.1:8000/scan -Method Post `
  -ContentType "application/json" -Body ($body | ConvertTo-Json -Depth 5)
```

Returns `201` with `risk_score`, `decision`, `severity_breakdown`, the full
`explanation` and `recommendation`, and the `deployment_id` that was written.
Interactive docs are at `http://127.0.0.1:8000/docs`. Run it with an empty JSON
object and you get a real, persisted, zero-finding deployment whose decision is
`BLOCK`: no scanner was selected, so nothing was examined. A clean scan is a
scanner that ran and reported `NO_FINDINGS`.

Drop `fixtures` and set `gitleaks = $true` to execute the real tool instead, if
it is installed (§8). Every adapter degrades to `UNAVAILABLE` when its tool is
missing, and a 201 still comes back with the failure reported per tool.

Read the stored result back — nothing is re-scanned or re-scored:

```powershell
$id = 1
Invoke-RestMethod "http://127.0.0.1:8000/deployments?environment=production&limit=10"
Invoke-RestMethod "http://127.0.0.1:8000/deployments/$id"
Invoke-RestMethod "http://127.0.0.1:8000/deployments/$id/findings?tool=GITLEAKS"
Invoke-RestMethod "http://127.0.0.1:8000/risk/$id"          # score, both decisions, contributions
Invoke-RestMethod "http://127.0.0.1:8000/explanation/$id"   # the stored explanation
Invoke-RestMethod "http://127.0.0.1:8000/trends?branch=main"
Invoke-RestMethod "http://127.0.0.1:8000/findings?severity=HIGH&environment=production"  # across deployments
```

Historical analytics (Phase 17) compares assessments only when they record the
same `project` (send `"project": "owner/repo"`; the CLI's `--project` defaults to
`GITHUB_REPOSITORY`), branch, environment and source, have FULL coverage and the
same scanners with the same REAL/FIXTURE origin. RESOLVED means absent from such
a later assessment, not proven fixed ([`docs/historical-analytics.md`](docs/historical-analytics.md)):

```powershell
Invoke-RestMethod "http://127.0.0.1:8000/analytics/overview?project=acme/app"
Invoke-RestMethod "http://127.0.0.1:8000/analytics/findings/resolved?project=acme/app&branch=main"
Invoke-RestMethod "http://127.0.0.1:8000/analytics/assessments/$id/comparison"
```

To score a report a CI job produced itself, send it to `POST /risk/evaluate`
with `data_origin = "REAL"` (or `"FIXTURE"` for sample data); the server runs no
scanner and reads no file. Fixture paths in `POST /scan` must lie inside
`fixtures/`, and fixtures are refused when `APP_ENV=production`.

The scripts in the repository root remain the better thing to demonstrate,
because they print what the model actually does rather than a summary of what it
should do:

```powershell
# 1. The six controlled scenarios, with the real outcome of each
.\.venv\Scripts\python.exe run_integration_scenarios.py

# 2. The same finding sets scored under four policies (S, C, X, G), written to reports/
.\.venv\Scripts\python.exe xprisk_comparative.py
```

`run_integration_scenarios.py` is the substantive one. TEST 4 and TEST 5 show the
contribution of the context model directly: six identical findings score **36.4**
in `development/internal` and **58.2** in `production/internet-facing`. It also
prints the two rows where the result contradicts the scenario name, which is
worth showing rather than hiding (see §18, gap 1).

`demo.cmd` (§13) runs both scripts, then starts the API and the dashboard, in
that order.

For a live scanner run, with the tool installed (§8):

```powershell
# Gitleaks 8.30.1 -> 2 findings
gitleaks dir demo-app/scenarios/insecure `
  --config fixtures/gitleaks/gitleaks.toml `
  --report-format json --report-path gl.json --redact

# Checkov 3.3.22 -> 24 failed checks; exits 1, which the adapter treats as SUCCESS
.\.venv\Scripts\checkov.cmd -d infrastructure/terraform `
  --framework terraform -o json
```

The dashboard presets in §13 replay recorded output from these tools, so nothing
needs to be installed to demo it.

## 18. Project status

Current delivery: **Phases 1-14 complete; 15-16 implemented and running on
GitHub** (Sprint 6). On GitHub the pipeline has so far shown one of its three
paths:

* **BLOCK: demonstrated.** Run 47279023590 (pull request, 2026-12-04, default
  `clean` targets): tests, the four scan jobs and the evaluation passed on REAL
  scanner output; the evaluation returned BLOCK (score 100.0, coverage FULL);
  the gate failed with exit 20, the verdict failed with exit 20, and nothing was
  deployed.
* **SAFE deployment: not yet verified.** No SAFE run on `main` has reached the
  `deploy` job yet. The `deploy` condition was corrected after that run so that
  a SAFE verdict can reach it at all ([`docs/ci-cd.md`](docs/ci-cd.md) §3).
* **WARNING approval: not yet verified.** It needs the `xprisk-warning-approval`
  Environment with required reviewers, which the repository does not have yet
  ([`docs/ci-cd.md`](docs/ci-cd.md) §4.1).

See [`docs/ci-cd.md`](docs/ci-cd.md) §9 for exactly what has and has not been
validated.

| Phase | Component | Status |
|---|---|---|
| 1 | Development environment, structure, configuration | Complete |
| 2 | Demo cloud-native application | Complete |
| 3 | Controlled security test cases | Complete |
| 4 | Trivy, Checkov, Gitleaks, SonarQube integration | Complete (3 of 4 verified live) |
| 5 | Finding collector | Complete |
| 6 | Finding normalization | Complete |
| 7 | PostgreSQL storage | Complete (Alembic migrations; SQLite and PostgreSQL 16 verified by the test suite) |
| 8 | Context model | Complete |
| 9 | Risk-scoring algorithm | Complete |
| 10 | SAFE / WARNING / BLOCK thresholds | Complete |
| 11 | Explainability engine | Complete |
| 12 | Orchestration services | Complete (`scan_service` composes scan → normalize → score → explain → persist) |
| 13 | FastAPI routers | Complete (10 endpoints, 18 with Phase 17's `/analytics`, including cross-deployment `GET /findings`; scoped, expiring bearer tokens with reload, audit log and failure limit; required outside development/test) |
| 14 | Streamlit dashboard | Complete (6 views over the HTTP API, Sprint 5; a 7th, Historical Analytics, added in Phase 17) |
| 15 | GitHub Actions CI/CD | Running on GitHub (tests on Linux, 4 scanner jobs, evaluation of REAL output; PostgreSQL service for the database tests added, not yet run on GitHub) |
| 16 | Risk-based deployment gate | Implemented; **BLOCK demonstrated on GitHub**. SAFE deployment and WARNING approval not yet verified there |
| 17 | Historical security analytics | Implemented and tested locally on SQLite and PostgreSQL 16: finding lifecycle, strict compatibility rules, migration `0005`, eight `/analytics` endpoints, dashboard view ([`docs/historical-analytics.md`](docs/historical-analytics.md)). Not yet run on GitHub |
| 18 | Verification (SAFE / WARNING on GitHub, branch protection) and the severity-floor decision | Open: needs hosted runs and an owner decision |
| 19 | Calibration study | Protocol and limitations written ([`docs/calibration-methodology.md`](docs/calibration-methodology.md)); the study itself needs labelled incident data and has not been run |
| 20 | Performance measurement | Measured locally on SQLite and PostgreSQL 16 ([`docs/performance.md`](docs/performance.md), `xprisk_performance.py`) |
| 21-23 | Docker, cloud, polish | Planned |

Phase 12 was the last structural gap. Before it, the storage layer was correct
but unreachable — nothing outside `tests/test_storage.py` called it, so
`xprisk_dev.db` held zero rows and the dashboard's *Deployment history* view was
permanently empty. `scan_service` is now the single caller, and
`tests/test_service_layer.py` asserts it stays that way.

### Promised in the source, not built

Three packages used to document architecture in the present tense that did not
exist. They now mark each item as done or planned, and the claims are guarded:

| Package | Before | Now |
|---|---|---|
| `backend/app/api/__init__.py` listed 6 routers, "all mounted by `main`" | Empty package; 0 routers | `scan` router done and mounted; the other 5 marked planned, each asserted to 404 |
| `backend/app/services/__init__.py` listed 6 services | Only `storage_service` existed | `scan_service` and `storage_service` done; the other 4 marked planned |
| `backend/app/schemas/__init__.py` described the API contract | Empty package | `scan.py` done; the `risk/evaluate` schemas marked planned |

The guards are inverted where the gap has closed.
`tests/test_service_layer.py::test_the_write_path_is_now_reachable` asserts
production code calls all three write methods, so if persistence ever becomes
unreachable again the suite fails — which is exactly the state this project was
in before Phase 12, and the state nobody noticed.

### Verified against real tools

| Tool | Version | Verification |
|---|---|---|
| Gitleaks | 8.30.1 | `gitleaks dir` — 2 findings on `demo-app/scenarios/insecure`, 0 on `demo-app/scenarios/clean` |
| Trivy | 0.75.0 | Image scan — `xprisk-vulnerable:demo` 651 findings, `xprisk-clean:demo` 283 |
| Checkov | 3.3.22 | `scenarios/insecure` 24 failed checks, `scenarios/clean` 8, `infrastructure/terraform` 53 |
| Docker | current | Both scenario images build; `python:3.6-slim` and `python:3.12-slim-bookworm` bases |

See [`demo-app/README.md`](demo-app/README.md),
[`infrastructure/terraform/README.md`](infrastructure/terraform/README.md),
[`demo-app/scenarios/README.md`](demo-app/scenarios/README.md) and
[`fixtures/README.md`](fixtures/README.md).

### Not yet verified

- **SonarQube.** The adapter has never been run against a live instance. It is an
  HTTP client, so the wrong-CLI-flag class of bug does not apply, but its
  severity handling is unconfirmed and probably needs its own policy the way
  Checkov's did.
- **SAFE deployment and WARNING approval on GitHub.** Only the BLOCK path has
  run there (see the start of this section). SonarQube was not configured in that
  run, so it was skipped as allowed by the workflow.
- **PostgreSQL in CI.** The `tests` job now starts a PostgreSQL 16 service and
  requires the PostgreSQL cases to run (§15). The configuration is tested
  locally and the suite passes against PostgreSQL 16, but the job has not yet
  run on GitHub with the service. The backend itself has not been operated
  against PostgreSQL beyond the tests.
- **Historical analytics on real pipeline history.** Lifecycle rules, migration
  `0005` and the `/analytics` endpoints are tested on SQLite and PostgreSQL 16
  with synthetic histories; no real multi-run CI history has been analysed yet.
  Assessments stored before `0005` have no project and are never compared.
- **API authentication against a served deployment.** Tokens, scopes, expiry,
  reload, the failure limit and the audit log are tested in-process in every
  environment (`tests/test_api_auth.py`). Startup refusal and token enforcement
  were also checked against a running uvicorn. It has not been operated behind
  TLS or a reverse proxy.

### Reproducing the risk model

```powershell
.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q   # full suite; PostgreSQL cases skip without XPRISK_TEST_POSTGRES_URL (§15)
.\.venv\Scripts\python.exe run_integration_scenarios.py       # the six scenarios
.\.venv\Scripts\python.exe xprisk_comparative.py              # comparative study
```

`run_integration_scenarios.py` prints what the model **actually does** on each
scenario, including where the result contradicts the scenario name. Two rows
currently disagree with their expected decision; both trace to the additive
scoring limitation recorded in [`docs/risk-model.md`](docs/risk-model.md) §7.2,
where a single CRITICAL secret scores 29.3 and lands in SAFE.

### Known gaps

1. **A single CRITICAL finding scores SAFE** (score 29.3 in
   production/internet-facing). Purely additive scoring always values *n* medium
   findings above *one* critical. Documented, not patched — see
   [`docs/risk-model.md`](docs/risk-model.md) §7.2 for why steepening the curve
   cannot fix it and what the conventional repair would cost.
2. **Checkov reports no severity.** Every Terraform resource check has
   `severity: null`, so IaC severity is uninformative and count is the only
   discriminating signal. No severities were invented to paper over this — see
   §7.3.
3. **Saturation hides differences.** Large real scanner outputs (651 and 283
   findings) score 100.0 in every context, so the score carries no information
   for them — see §7.5.
4. **The dashboard needs the API running.** It is a pure HTTP client (Sprint 5),
   so with the API down it shows only a connection error and the command that
   starts it. Its presets replay `fixtures/` and are always labelled FIXTURE.
5. **API access is token-based, not identity-based.** Tokens are named per
   client and scoped `read`/`write`, but there are no user accounts, SSO or
   finer roles. The failed-authentication limit is per process and in memory.
   Development and test run unauthenticated when no credential is set. See
   `docs/api.md`, *Security*.
6. **The `sonarqube/` fixtures are the only invented data left.** Every other
   fixture is genuine scanner output, regenerated by
   `tools/regenerate_fixtures.py` and `tools/regenerate_trivy_fixtures.py`.
   See [`fixtures/README.md`](fixtures/README.md) for the provenance table.
7. **~39 environment variables in `.env.example` are declared but not read.**
   Grouped and annotated in that file.
8. **The CI gate enforces the model's weaknesses too.** With the shipped demo
   targets every real run is expected to BLOCK (saturation), and a single
   CRITICAL secret passes as SAFE. The gate applies the configured decision and
   does not correct it. See [`docs/ci-cd.md`](docs/ci-cd.md) §7.

### Three defects found while verifying the run instructions

All three were found by executing the commands in this README rather than reading
them, and all three are now covered by tests.

- **Checkov silently dropped all 24 findings** when XPRisk was started without
  activating the virtual environment. Every command in this README uses
  `.\.venv\Scripts\python.exe`, which selects the interpreter but does *not*
  extend `PATH` — so the pip-installed `checkov` console script was
  unresolvable and the adapter reported `UNAVAILABLE`. The assessment still
  completed, just without a third of its findings and without an obvious error.
  `scanners.base._locate_executable` now also searches the running
  interpreter's own `Scripts` directory. Six tests cover it, including the
  inverse property: a native binary still inherits the environment untouched.
- **The documented backend command did not start.** §12 said to run
  `python -m uvicorn backend.app.main:app`, but `main.py` imported its settings
  with `from app.config import ...`, which resolves only when `backend/` is on
  `sys.path` — not what uvicorn sets up. It raised
  `ModuleNotFoundError: No module named 'app'` on the first line. The whole suite
  passed, because no test imported the module at all. Fixed, and
  `tests/test_backend_app.py` now imports it the way uvicorn does.
- **§17 documented four endpoints that do not exist.** `POST /scan`,
  `GET /risk/{id}`, `GET /explanation/{id}` and `POST /risk/evaluate` all returned
  404. A copy-paste of that section produced four errors. It now shows one
  working `POST /scan` request and states plainly that the other three do not
  exist.

### The fixtures are real scans

Most of what the dashboard displays is replayed from genuine scanner output:

| Fixture | Origin | Findings |
|---|---|---|
| `trivy/sample_image_scan.json` | Trivy 0.75.0 on `xprisk-vulnerable:demo` | 651 |
| `trivy/sample_image_scan_clean.json` | Trivy 0.75.0 on `xprisk-clean:demo` | 283 |
| `checkov/terraform_insecure.json` | Checkov 3.3.22, `scenarios/insecure` | 24 |
| `checkov/terraform_clean.json` | Checkov 3.3.22, `scenarios/clean` | 8 |
| `gitleaks/secrets_detected.json` | Gitleaks 8.30.1, redacted | 2 |
| `sonarqube/issues_sample.json` | hand-written; no live SonarQube run exists | 2 |

Two things that were wrong and are now corrected, because both would have been
caught by an examiner who ran the tools:

- The Trivy fixture used to contain invented CVE identifiers
  (`CVE-2023-12345`). It now holds a complete, untruncated real scan.
- The Checkov fixture used to declare `"severity": "HIGH"` on every check. Real
  Checkov emits `severity: null`, which is what §7.3 of the risk model documents.
  The fixture contradicted the documentation it was meant to illustrate.

The hardened scenarios are genuinely not clean, and the fixtures now say so: the
hardened image still carries 283 known advisories and the hardened Terraform
still fails 8 Checkov checks.

## 19. Security notes

This project is a security tool, so it holds itself to the constraints it
enforces on others:

- **No credentials in code.** Every secret is an environment variable. None are
  committed. `.env` is git-ignored.
- **No shell injection.** Tools run via `subprocess.run` with an explicit
  argument list and `shell=False`. No command string is ever built from user
  input.
  - **One documented exception.** On Windows, a pip-installed Python CLI is a
    `.cmd` batch shim, and `subprocess` with `shell=False` cannot execute one
    (`subprocess` does not consult `PATHEXT`; only `CreateProcess` appends
    `.exe`). Verified with checkov 3.3.22: `subprocess.run(["checkov", ...],
    shell=False)` raises `FileNotFoundError` even though the shim is on `PATH`.
    `scanners.base.resolve_executable()` therefore resolves such a shim and
    invokes it as `COMSPEC /d /c <shim> <args...>`. The lookup is `PATH` first,
    then the running interpreter's own `Scripts` directory, because a tool
    installed into the virtual environment is invisible unless it has been
    activated.
    - Real executables — `gitleaks.exe`, `trivy.exe` — are untouched and still
      run with `shell=False`.
    - Arguments are still passed as a list and are never concatenated into a
      command string. Only `cmd.exe` itself interprets them.
    - `/d` disables AutoRun script execution.
    - The shim's own directory is placed at the front of the child's `PATH`, and
      only for a resolved shim. A pip shim locates its interpreter by scanning
      `PATH`; without this it runs the system Python and fails with
      `ModuleNotFoundError`. The value comes from a resolved executable path, not
      from input, and a native binary inherits the environment unchanged
      (`scanners.base._shim_child_env`).
- **No `eval` or `exec`** anywhere in the project.
- **Untrusted scanner output.** Every scanner report is shape-validated before
  use, because a malformed report must not be able to crash the backend.
- **Parameterized database access only**, via the SQLAlchemy ORM.
- **No secret values stored or returned.** Secret *values* are redacted before
  a finding is persisted or returned; only a short masked preview is kept.
- **Logging excludes secrets.** Tokens, passwords and connection strings are
  never logged; the database URL is redacted before it appears in any log line.
- **API access is fail-closed.** Bearer tokens with `read`/`write` scopes and
  optional expiry, from `XPRISK_API_TOKEN` or a file of SHA-256 digests (never
  plain text). There is no default. Outside development and test the API
  refuses to start without a credential. Matching is constant-time, failed
  attempts are limited per client (429), and decisions are audited by token
  name. It is not JWT or OAuth, and there are no user accounts
  (`docs/api.md`, *Security*).

## 20. Roadmap

### Completed ahead of plan

- [x] Comparative analysis: severity-only (S) vs context-neutral severity ×
      category (C) vs context-aware XPRisk (X) vs an any-CRITICAL severity gate (G)
      (`xprisk_comparative.py`, results in
      [`reports/comparative_study_results.json`](reports/comparative_study_results.json),
      analysis in [`docs/risk-model.md`](docs/risk-model.md) §9). Corrected in
      Sprint 2: the first version applied context to every policy, so it could not
      isolate context. The corrected study does **not** show context-aware
      decisions to be better (context changed 1 of 36 decisions). No max-CVSS
      baseline yet, because the fixtures carry no CVSS data.

### Remaining

- [x] Read-side API and `POST /risk/evaluate` (Phase 13, Sprint 4).
- [x] API authentication (scoped, expiring bearer tokens; reloadable token file;
      audit log; failed-attempt limit; required outside development/test), a
      cross-deployment `GET /findings`, and indexes for it (migration 0004).
- [x] Dashboard over HTTP: overview, history, findings, risk analysis,
      explainability and assessment submission (Phase 14, Sprint 5).
- [ ] SonarQube against a live instance (closes the last unverified adapter)
- [x] PostgreSQL cases in CI: the `tests` job runs a PostgreSQL 16 service and
      fails rather than skips if the cases cannot run (§15). Passes locally
      against PostgreSQL 16; first run on GitHub pending.
- [x] Pytest marker taxonomy applied: every test is `unit` or `integration`,
      with `contract`, `fixture` and `slow` on top, and `pytest -m <marker>`
      selects real tests (§15). The 7 former `xfailed` marker checks now pass.
- [x] GitHub Actions pipeline running the full scan chain (Phase 15, Sprint 6):
      tests, Gitleaks, Trivy, Checkov, SonarQube when configured, evaluation of
      REAL reports only.
- [x] XPRisk as a deployment gate (Phase 16, Sprint 6): BLOCK fails the
      workflow, WARNING waits for a protected Environment's reviewer.
- [x] Validate BLOCK on GitHub: the gate failed with exit 20, the verdict failed,
      nothing was deployed (run 47279023590, 2026-12-04).
- [ ] Validate WARNING on GitHub: a run waiting for, then honouring, an approval
      and a rejection, after the owner creates the `xprisk-warning-approval`
      Environment with required reviewers ([`docs/ci-cd.md`](docs/ci-cd.md) §4.1, §8).
- [ ] Validate SAFE on GitHub: a SAFE run on `main` passing the verdict and
      reaching the `deploy` placeholder. `app` (the hardened demo application
      image) is now the default target set; it was SAFE locally on 2026-12-04
      (Trivy 0, Checkov 0 failed, Gitleaks 0) but has not yet run on GitHub.
- [ ] Require the `XPRisk verdict` check in branch protection for `main`
      ([`docs/ci-cd.md`](docs/ci-cd.md) §4.2).
- [x] Historical analytics (Phase 17): NEW / PERSISTENT / RESOLVED / RECURRING /
      UNKNOWN per finding between compatible, complete assessments; risk and
      scanner trends; `/analytics` endpoints and dashboard view (migration 0005).
      RESOLVED does not prove a fix ([`docs/historical-analytics.md`](docs/historical-analytics.md)).
- [ ] Calibration study: fit the weights to labelled incident data rather than
      asserting them (Phase 19). This is what would turn the risk model from a
      documented heuristic into a validated metric — see
      [`docs/risk-model.md`](docs/risk-model.md) §8.
- [ ] A severity floor, so a single CRITICAL finding cannot score SAFE. Additive
      scoring structurally cannot fix this; the repair is a new component, not a
      new constant — see [`docs/risk-model.md`](docs/risk-model.md) §7.2.
- [x] Performance measurement report (Phase 20): [`docs/performance.md`](docs/performance.md),
      generated from `reports/performance_results.json` by `xprisk_performance.py`.
      One Windows workstation, sequential requests; not a load test.
- [ ] Containerize backend, dashboard and PostgreSQL (Phase 21)
- [ ] Cloud deployment (Phase 22)

---

**XPRisk** - Explainable Context-Aware Risk Assessment Framework for Secure
Cloud-Native CI/CD Pipelines. Licensed under the [MIT License](LICENSE).
