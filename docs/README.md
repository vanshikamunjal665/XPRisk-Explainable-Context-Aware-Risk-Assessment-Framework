# XPRisk Documentation

| Document | Phase | Purpose |
|---|---|---|
| [`risk-model.md`](risk-model.md) | 9 | **The research core.** Severity weights, context multipliers, the normalization curve and the decision thresholds, each with its rationale, worked examples, sensitivity notes and an explicit statement of what is *not* claimed. |
| [`architecture.md`](architecture.md) | 1-14 | Layer diagram, dependency rules and the rationale for each separation. |
| [`phase-3-controlled-test-cases.md`](phase-3-controlled-test-cases.md) | 3 | The deliberately insecure and hardened demonstration targets (secrets, container, IaC) and what each scanner is expected to find. |
| [`ci-cd.md`](ci-cd.md) | 15-16 | The CLI, the GitHub Actions pipeline, scan targets and scenarios, the deployment gate and its exit codes, repository configuration and the GitHub test plan. |
| [`api.md`](api.md) | 13 | Endpoint reference beyond the auto-generated OpenAPI docs. |
| [`historical-analytics.md`](historical-analytics.md) | 17 | Finding lifecycle (NEW, PERSISTENT, RESOLVED, RECURRING, UNKNOWN), comparison compatibility rules, storage, endpoints and limitations. |
| [`calibration-methodology.md`](calibration-methodology.md) | 19 | How the model's constants must be calibrated against labelled outcomes (data, analysis plan, threats to validity), and the research limitations that apply until then. Protocol only: no study has been run. |
| [`security.md`](security.md) | 13-16 | The security controls end to end (API authentication, provenance, fail-closed coverage, CI supply chain, secrets, the demo image) and the known gaps. |
| [`real-scanner-verification.md`](real-scanner-verification.md) | 4-17 | Real Gitleaks 8.30.1 and Checkov 3.4.14 runs on Windows (clean and insecure scenarios) through the adapters, normalizer, risk engine, API, persistence, analytics and dashboard; Trivy blocked by Windows Application Control. |
| [`deployment.md`](deployment.md) | 21 | Production deployment: the backend Docker image with Gitleaks, Trivy and Checkov on Render, Streamlit Community Cloud secrets (`XPRISK_API_URL`), and how to verify that scans run on the deployed backend. |
| [`performance.md`](performance.md) | 20 | Measured time of each pipeline stage, scaling with finding count, end-to-end `POST /risk/evaluate` and read endpoints on SQLite and PostgreSQL, with the method and its limits. |

## Validation status (2026-12-04, after Phase 17)

Measured on Windows, Python 3.12, Streamlit 1.65.0, httpx 0.28.1:

- Full suite on SQLite: 1256 passed, 266 skipped (265 PostgreSQL cases without
  `XPRISK_TEST_POSTGRES_URL`, 1 symlink case this Windows account cannot run),
  0 failed. The same suite with a local PostgreSQL 16 server earlier the same day
  (before the CORS tests were added): 1515 passed, 2 skipped, 0 failed.
- `python xprisk_comparative.py --check`: the stored results match a fresh run.
- Dashboard: all seven views, and every Historical Analytics section, render on
  Streamlit 1.65 against a running API.

Changes in this review:

- **Dashboard widths.** Charts and tables use `width="stretch"`. A short-lived
  edit to `width=None` was reverted: Streamlit 1.65 rejects it
  (`StreamlitInvalidWidthError`), which failed 26 dashboard tests. Streamlit
  older than about 1.46 is not supported.
- **Dependencies.** `streamlit>=1.40,<2.0` and `httpx>=0.27,<1.0`, unchanged
  from the last commit; temporary tighter pins (`streamlit<1.50`,
  `streamlit==1.40.0`, `httpx<0.28`) were removed.
- **CORS.** `CORSMiddleware` reads `CORS_ORIGINS`. Only explicitly listed origins
  are allowed; a `*` entry is ignored with a warning; credentials mode is off
  (authentication is a Bearer header, not a cookie). CORS never bypasses the
  token check (`test_cors_never_bypasses_the_token_check`).
- **Settings.** `populate_by_name=True` on `AppSettings` has no effect on which
  environment variables are read and is not needed for constructing settings by
  field name; it is harmless and was left in place.

Not verified here: GitHub Actions (including the PostgreSQL job) has not run
this work; live scanners other than through recorded fixtures were not run.
Live Gitleaks and Checkov runs were verified later the same day; see
[`real-scanner-verification.md`](real-scanner-verification.md) (Trivy still unverified).

## Reporting artifacts

The project follows a seven-step methodology. These documents are the
evidence for the written phases:

| Methodology step | Evidence produced by the code |
|---|---|
| 2. Identification of requirements | Endpoint schemas, validated context model, risk-model configuration surface |
| 3. Identification of algorithm | `docs/risk-model.md` |
| 4. Comparative study | `risk_engine/strategies.py` (pluggable aggregation) and the Phase 19 report |
| 5. Design and development | This directory, plus module-level docstrings |
| 6. Implementation | The repository itself |
| 7. Results | Phase 19 protocol, [`calibration-methodology.md`](calibration-methodology.md) (study not run), and the Phase 20 report, [`performance.md`](performance.md) |

## A note on honesty in documentation

Two kinds of statement are kept strictly separate throughout this project:

**Measured.** Anything produced by running the code, such as a finding count, a
score or a duration. Always accompanied by how it was obtained.

**Asserted.** Design decisions such as the severity weights and context
multipliers. These are *prototype values chosen to be reasonable and
defensible*, not empirically proven constants. `docs/risk-model.md` states this
explicitly, because presenting an arbitrary weight as a scientific result is
the fastest way to lose credibility in an evaluation.

The same rule applies to fixture data. Findings produced from
`fixtures/` are labelled `"data_origin": "FIXTURE"` and are never described as
real scanner output.