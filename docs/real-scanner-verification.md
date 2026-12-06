# Real scanner verification (Windows workstation)

**Date:** 2026-12-04 · **Branch:** `shagun` · **Commit:** `2f44b4a985c59247065534857603026f288f3e62`
**Host:** Windows 11 Pro 10.0.26300, Python 3.12.10

This document records which security scanners **actually executed** on a
Windows development workstation, and what XPRisk did with their real output.
Everything here comes from real scanner runs. Fixtures appear in this document
in one place only: §8 compares them against the real output.

## 1. Summary

| Scanner | Installed | Executed | Raw JSON | Normalized | Risk assessment |
|---|---|---|---|---|---|
| Trivy | Yes (WinGet) | **BLOCKED** | — | — | — (recorded as `UNAVAILABLE` in §6.2) |
| Gitleaks | Yes (WinGet, 8.30.1) | **Verified** | Valid JSON, 5 reports | clean 0 · insecure 2 · repo history 6 | clean SAFE (0.00) · insecure WARNING (51.36) · repo history BLOCK (89.65) |
| Checkov | Yes (`checkov-env`, 3.4.14) | **Verified** | Valid JSON, 3 reports | clean 8 · insecure 24 | clean BLOCK (72.32) · insecure BLOCK (100.00) |

Combined, per scenario (Gitleaks + Checkov, the same context for both):

| Scenario | Findings | Score | Engine decision | Coverage | Final decision |
|---|---|---|---|---|---|
| clean | 8 (8 IAC MEDIUM) | 72.32 | BLOCK | FULL (2 of 2 selected) | **BLOCK** |
| insecure | 26 (24 IAC MEDIUM, 1 SECRET CRITICAL, 1 SECRET HIGH) | 100.00 | BLOCK | FULL (2 of 2 selected) | **BLOCK** |
| clean + Trivy declared UNAVAILABLE | 8 | 72.32 | BLOCK | PARTIAL | **BLOCK** |
| insecure + Trivy declared UNAVAILABLE | 26 | 100.00 | BLOCK | PARTIAL | **BLOCK** |

Risk context for every assessment: `environment=production`,
`exposure=internet-facing`, `change_status=new`, giving a context uplift of
×1.6. The exposure vocabulary is `internal | internet-facing`
(`risk_engine/context.py`). "Public" was requested; `internet-facing` is the
engine's name for it, and it is also the CI default (`XPRISK_EXPOSURE`,
`.github/workflows/xprisk.yml:81`).

Execution status is recorded separately from the finding count. A run with
status `NO_FINDINGS` (exit code 0, valid `[]`) is a completed scan. It is not a
failure.

## 2. Environment

| Item | Result |
|---|---|
| Project interpreter | `.venv\Scripts\python.exe` (Python 3.12.10). Checkov is **not** installed in it. |
| Checkov environment | `checkov-env\` is a separate venv (`include-system-site-packages = false`) holding checkov 3.4.14. It is now listed in `.gitignore`. |
| Gitleaks | `C:\Users\HP\AppData\Local\Microsoft\WinGet\Packages\Gitleaks.Gitleaks_Microsoft.Winget.Source_8wekyb3d8bbwe\gitleaks.exe`. `gitleaks version` prints `8.30.1`, exit 0. The Authenticode status is also `NotSigned`, yet Application Control allows it to run. |
| Trivy | `C:\Users\HP\AppData\Local\Microsoft\WinGet\Packages\AquaSecurity.Trivy_Microsoft.Winget.Source_8wekyb3d8bbwe\trivy.exe`. Authenticode `NotSigned`, and execution is blocked by Windows Application Control. |
| Docker | The client is installed (29.8.1). `docker info` fails with `failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine ... The system cannot find the file specified.` The daemon is not running. |

### 2.1 Version differences from CI

| Tool | Local | CI pin (`.github/workflows/xprisk.yml:70-74`) |
|---|---|---|
| Gitleaks | 8.30.1 | 8.30.1 |
| Trivy | not executable | 0.75.0 |
| Checkov | **3.4.14** | **3.3.22** |

Checkov 3.4.14 is newer than the CI pin. Even so, its failed checks on both
Terraform scenarios are **identical** (check id and resource) to the recorded
fixtures (§8), so for these targets the version difference changed nothing.
Other Terraform could produce different results between the two versions.

## 3. Windows restrictions

* **Trivy is BLOCKED.** Windows Application Control refuses to run the
  unsigned `trivy.exe`. As instructed, it was not bypassed, no security setting
  was changed, and execution was not retried. The approved alternative was the
  official `aquasec/trivy:0.75.0` image, but the Docker Desktop daemon was not
  running when checked (`docker info`, above). No container was pulled or run,
  and no Trivy result in this document is real. Fixture output was not used
  in Trivy's place.
* **The `checkov.cmd` shim picks the wrong interpreter.** Run directly,
  `checkov-env\Scripts\checkov.cmd --version` fails with
  `ModuleNotFoundError: No module named 'checkov'`. The shim takes the first
  `python.exe` on `PATH`, which is the system Python. Two ways to run it
  correctly:
  * directly: `checkov-env\Scripts\python.exe checkov-env\Scripts\checkov ...`
  * through XPRisk: `CheckovScanner(executable="<repo>\checkov-env\Scripts\checkov.cmd")`.
    The adapter's `_shim_child_env()` (`scanners/base.py`) puts the shim's
    own folder first on the child's `PATH`, so the shim resolves to
    `checkov-env`'s interpreter. This was verified: the adapter runs returned
    status `SUCCESS`.
* **Checkov reports Windows-style paths.** On Windows, Checkov writes
  `file_path` as `\main.tf`. The normalizer includes the file path in
  `XPRiskFinding.id` (`normalize_checkov`, `normalizer/normalizer.py:251`), so
  Checkov finding ids produced on Windows will not match ids produced on the
  Linux CI runner for the same check. That breaks the history comparison
  only if Windows and Linux assessments are mixed in one project.
  This is an observation only; no code was changed.

## 4. Commands, targets and raw reports

All raw output is under `reports/real-scan/`, which is ignored by Git
(`.gitignore` rule `reports/*`, checked with `git check-ignore -v`). Commands
were run from the repository root.

### 4.1 Gitleaks (direct CLI)

Every run used `--redact`. The common suffix is
`--report-format json --report-path <report> --redact --no-banner --exit-code 1`.

| Target | Command (before the common suffix) | Exit | Status | Findings | Report |
|---|---|---|---|---|---|
| Full git history, default rules | `gitleaks git .` | 1 | leaks found | 6 | `reports/real-scan/gitleaks/repo-git-history-default.json` |
| Full git history, XPRisk rules | `gitleaks git . --config fixtures/gitleaks/gitleaks.toml` | 1 | leaks found | 12 | `reports/real-scan/gitleaks/repo-git-history-xprisk-config.json` |
| Working tree, default rules | `gitleaks dir .` | 1 | leaks found | 373 | `reports/real-scan/gitleaks/repo-working-tree-default.json` |
| `demo-app/scenarios/clean` (as in CI) | `gitleaks dir demo-app/scenarios/clean --config fixtures/gitleaks/gitleaks.toml` | 0 | no leaks | 0 | `reports/real-scan/gitleaks/scenario-clean.json` (`[]`) |
| `demo-app/scenarios/insecure` (as in CI) | `gitleaks dir demo-app/scenarios/insecure --config fixtures/gitleaks/gitleaks.toml` | 1 | leaks found | 2 | `reports/real-scan/gitleaks/scenario-insecure.json` |

Notes:

* For the git-history runs, Gitleaks reported `13 commits scanned`.
  `git rev-list --count HEAD` reports 19 (12 non-merge, 7 merge).
* The 373 findings in the working-tree run are mostly third-party package
  files inside the local virtual environments: 351 in `checkov-env/`, 19 in
  `.venv/`, 2 in `tests/`, 1 in `demo-app/`. Neither venv is tracked. This run
  shows why the CI job scans the scenario folders rather than `.`.
* Every report was validated as a JSON array. In all 393 finding records,
  each non-empty `Secret`, `Match` and `Line` field contains `REDACTED`
  (checked by a script; zero exceptions).

Findings from the repository history (rule, file:line, commit). No values
are shown:

| Rule | Location | Commit |
|---|---|---|
| private-key | `demo-app/scenarios/insecure/secrets/fake_secrets.env:40` | a587e27, e76d31b |
| xprisk-test-secret (XPRisk config only) | `demo-app/scenarios/insecure/secrets/fake_secrets.env:33` | a587e27, e76d31b |
| xprisk-test-secret (XPRisk config only) | `fixtures/README.md:80,115,134,169` | a587e27, e76d31b |
| generic-api-key | `tests/test_cli.py:365,393` (historical line numbers) | 79c55d8 |
| generic-api-key | `tests/test_cli.py:400,430` (historical line numbers) | a587e27 |

The `fake_secrets.env` and `fixtures/README.md` findings are the deliberate,
labelled Phase 3 test material. The `tests/test_cli.py` matches are in test
code: for example, `secret = "..."` exercises the CLI's secret scrubbing, and
one is a `monkeypatch.setenv` call. They look like test placeholders, but they
should be reviewed by a person. This verification did not judge them.

### 4.2 Checkov (direct CLI)

Command: `checkov-env\Scripts\python.exe checkov-env\Scripts\checkov -d <target> --framework terraform -o json > <report>`

`--quiet` was **not** used for these direct runs, because it removes
`passed_checks` from the JSON and the passed counts would be lost.

| Target | Exit | Passed | Failed | Skipped | Parse errors | Resources | Report |
|---|---|---|---|---|---|---|---|
| `infrastructure/scenarios/clean` | 1 | 23 | 8 | 0 | 0 | 6 | `reports/real-scan/checkov/scenario-clean.json` |
| `infrastructure/scenarios/insecure` | 1 | 3 | 24 | 0 | 0 | 3 | `reports/real-scan/checkov/scenario-insecure.json` |
| `infrastructure/terraform` | 1 | 23 | 53 | 0 | 0 | 16 | `reports/real-scan/checkov/infrastructure-terraform.json` |

Exit code 1 means "failed checks present"; the scan itself completed. Every
failed check has `severity: null`. Checkov only fills in severities when a
Prisma Cloud API key is configured, and none was used.

Failed checks:

* **clean:** CKV2_AWS_5, CKV2_AWS_61, CKV2_AWS_62, CKV_AWS_144, CKV_AWS_145,
  CKV_AWS_18, CKV_AWS_23, CKV_AWS_382. These are on `aws_s3_bucket.secure` and
  `aws_security_group.secure`.
* **insecure:** the 24 checks on `aws_security_group.insecure`,
  `aws_s3_bucket.insecure` and `aws_iam_policy.insecure`. Examples:
  CKV_AWS_23/24/25 (security group), CKV_AWS_20/21/18 (S3), and
  CKV_AWS_62/63/286–290/355 (IAM).

### 4.3 Trivy

Not executed (see §3). No command was run apart from finding the executable
on `PATH`, checking its signature, and running `docker info`.

## 5. XPRisk processing of the real output (Phase 4)

**Script:** `phase4_verify.py`. It is a throwaway script kept outside the
repository; its output is preserved in `reports/real-scan/xprisk/phase4-summary.json`.

The scanners were executed **a second time, live, through the existing
adapters**:

* `ScannerService(gitleaks=GitleaksScanner(), checkov=CheckovScanner(executable=...checkov-env\Scripts\checkov.cmd)).collect(...)`
* Gitleaks used `gitleaks_mode="dir"` and `gitleaks_config="fixtures/gitleaks/gitleaks.toml"`.
* Checkov used `checkov_framework="terraform"`.

The results then went through `normalizer.normalize_result()` and
`RiskEngine().assess_from_strings(...)`, with coverage from
`risk_engine.coverage.evaluate_coverage()`. Adapter flags were not changed.
The adapter's own Checkov command still includes `--quiet`.

For each scanner result, the summary records the adapter's finding count and
how many findings the scanner's parser extracted from the direct-CLI report
in §4. The counts matched in every case.

| Run | Adapter status | Return code | Adapter findings | Direct-CLI findings | Normalized | Score | Decision |
|---|---|---|---|---|---|---|---|
| Gitleaks clean | NO_FINDINGS | 0 | 0 | 0 | 0 | 0.00 | SAFE |
| Gitleaks insecure | SUCCESS | 1 | 2 | 2 | 2 | 51.36 | WARNING |
| Gitleaks repo history (adapter `mode="git"` runs `gitleaks detect --source .`, default rules) | SUCCESS | 1 | 6 | 6 | 6 | 89.65 | BLOCK |
| Checkov clean | SUCCESS | 1 | 8 | 8 | 8 | 72.32 | BLOCK |
| Checkov insecure | SUCCESS | 1 | 24 | 24 | 24 | 100.00 | BLOCK |
| **Combined clean** | — | — | 8 | — | 8 | 72.32 | **BLOCK** |
| **Combined insecure** | — | — | 26 | — | 26 | 100.00 | **BLOCK** |

Every normalized finding carries `metadata.data_origin = "REAL"`.

Sanitized normalized examples. `XPRiskFinding` never holds a secret value,
because `parse_gitleaks_report()` drops `Secret` and `Match`.

| id | tool | category | severity | rule | location | resource |
|---|---|---|---|---|---|---|
| xprisk-acbef9f9cc46e54b | GITLEAKS | SECRET | CRITICAL | private-key | `demo-app/scenarios/insecure/secrets/fake_secrets.env:40` | (same file) |
| xprisk-e0494e142f43eb58 | GITLEAKS | SECRET | HIGH | xprisk-test-secret | `demo-app/scenarios/insecure/secrets/fake_secrets.env:33` | (same file) |
| xprisk-04a4d35c475b0c8a | CHECKOV | IAC | MEDIUM | CKV_AWS_23 | `\main.tf:45` | aws_security_group.insecure |
| xprisk-4e9780c8e49d12b3 | CHECKOV | IAC | MEDIUM | CKV_AWS_23 | `\main.tf:52` | aws_security_group.secure |
| xprisk-60b0356ded982bc1 | GITLEAKS | SECRET | MEDIUM | generic-api-key | `tests/test_cli.py:400` | (same file) |

How severities were assigned:

* **Checkov:** every real finding has a null severity. `normalize_checkov`
  therefore applies its documented missing-severity policy (`MEDIUM`) and
  records `severity_policy` in the metadata.
* **Gitleaks:** severity comes from the rule-id policy table
  (`GITLEAKS_RULE_SEVERITY`): `private-key` maps to CRITICAL,
  `xprisk-test-secret` to HIGH, and the default is MEDIUM.

### Why the "clean" scenario is BLOCK

Real Checkov 3.4.14 still reports 8 failed checks on the hardened Terraform.
At MEDIUM × IAC with the production/internet-facing uplift (×1.6), those 8
findings score 72.32. That is above the BLOCK threshold of 70. This agrees
with what `docs/ci-cd.md:368` already states ("The hardened Terraform's 8
Checkov failures alone score 72.32"), so real execution reproduces the
documented figure exactly. The clean **Gitleaks** scenario is genuinely
clean: zero findings, SAFE.

No scoring logic or threshold was changed to produce or alter these results.

## 6. End-to-end verification (Phase 5)

**Script:** `phase5_e2e.py`, kept outside the repository; its output is in
`reports/real-scan/xprisk/phase5-e2e.json`.

**Setup:**

* The app was built with `backend.app.main.create_app(AppSettings(app_env="development", database_url=<temp>, xprisk_api_token=<random>), scan_service=ScanService(...real ScannerService...))`.
* Requests went through FastAPI's `TestClient` (in-process).
* **Database:** a temporary SQLite file in the session scratchpad, outside
  the repository. The script refuses to run with a path inside the repo. The
  database was migrated with `upgrade_database()`.
* **Auth:** a random Bearer token was generated in-process. It was never
  printed or written; a scan of all outputs confirmed it appears nowhere.

### 6.1 Authentication

| Request | HTTP |
|---|---|
| `GET /health` (no token) | 200 `healthy` |
| `GET /deployments` (no token) | **401** |

At import, `backend/app/main.py:233` builds a module-level `app` with default
settings, and that build prints the "no authentication" warning. The app
under test was built with a token. It enforced authentication, as the 401
shows.

### 6.2 Assessment endpoints with real data

| # | Request | Scanners | HTTP | Findings | Score | Score decision | Coverage | Decision |
|---|---|---|---|---|---|---|---|---|
| 1 | `POST /scan` clean, live (scanners executed by the API) | gitleaks `NO_FINDINGS`, checkov `SUCCESS` | 201 | 8 | 72.32 | BLOCK | FULL | BLOCK |
| 2 | `POST /scan` insecure, live | gitleaks `SUCCESS`, checkov `SUCCESS` | 201 | 26 | 100.00 | BLOCK | FULL | BLOCK |
| 3 | `POST /risk/evaluate` with the preserved clean raw reports, Trivy declared `UNAVAILABLE` | + trivy `UNAVAILABLE` | 201 | 8 | 72.32 | BLOCK | PARTIAL | BLOCK |
| 4 | `POST /risk/evaluate` with the preserved insecure raw reports, Trivy declared `UNAVAILABLE` | + trivy `UNAVAILABLE` | 201 | 26 | 100.00 | BLOCK | PARTIAL | BLOCK |

Every assessment reported `data_origins = {gitleaks: REAL, checkov: REAL}`.
The Trivy failure is recorded with this error text: *"trivy.exe blocked by
Windows Application Control (NotSigned); Docker daemon not running, so
aquasec/trivy:0.75.0 could not be used"*. No Trivy findings exist, real or
fixture.

`dashboard.service.matching_fixture()` returned `None` for all four
scenario reports, so the dashboard would accept them as REAL uploads.

### 6.3 Persistence

* `GET /risk/{1..4}` returned the stored score and decision for each.
* `GET /deployments/{id}/findings` returned 8, 26, 8 and 26 findings.
* `GET /explanation/2` returned the explanation and recommendation.
* A **second, separately built app instance** on the same database file
  returned all 4 assessments from `/analytics/risk-trends` and `/trends`.

Row counts read directly from SQLite:

| Table | Rows |
|---|---|
| deployments | 4 |
| findings | 68 (8 + 26 + 8 + 26) |
| risk_factors | 68 |
| finding_histories | 68 |
| finding_lifecycle_events | 76 |
| assessment_comparisons | 4 |

### 6.4 Historical analytics

* **`GET /analytics/overview?project=xprisk-real-verification`:** 4
  assessments, all with a project set.
* **`GET /analytics/risk-trends`:** 4 points.
  * #1 scan, 72.32, BLOCK, FULL
  * #2 scan, 100.0, BLOCK, FULL
  * #3 evaluate, 72.32, BLOCK, PARTIAL
  * #4 evaluate, 100.0, BLOCK, PARTIAL
* **`GET /analytics/scanners`:**
  * GITLEAKS: `SUCCESS` 2, `NO_FINDINGS` 2, all REAL.
  * CHECKOV: `SUCCESS` 4, all REAL.
  * TRIVY: `UNAVAILABLE` 2, no data origin.
  * SONARQUBE: `NO_DATA`, reported as "not selected ... no data, not zero
    findings".
* **`GET /analytics/assessments/2/comparison`** (insecure against the clean
  baseline): status `COMPARED`.
  * 26 NEW: 24 Checkov and 2 Gitleaks.
  * 8 RESOLVED: the `*.secure` resources, which are absent from the
    insecure run because it scans a different file.
  * The API itself adds that RESOLVED "does not prove the vulnerability is
    fixed".
* **`GET /analytics/findings/lifecycle`:** NEW 26, RESOLVED 8, UNKNOWN 34.
  The UNKNOWN entries come from the two PARTIAL-coverage assessments, which
  are by design not compared as complete.

### 6.5 Streamlit dashboard

`dashboard/app.py` was rendered with Streamlit's `AppTest`.
`dashboard.api_client.client_from_env` pointed at an `XPRiskClient` that wraps
the same authenticated in-process API, so every view showed this real data.

| View | Exceptions | Result |
|---|---|---|
| overview | none | rendered; shows BLOCK |
| history | none | rendered; 1 table |
| risk (deployment 2) | none | rendered; 3 tables; shows BLOCK |
| findings (deployment 2) | none | rendered; 1 table |
| analytics | none | rendered |
| explain (deployment 2) | none | rendered. Metrics: current score 100.0, target (WARNING) < 70, projected after fixes 100.0. The app's own `st.error` notice: "Fixing the listed findings alone cannot reach the target decision in this context." This is content, not a failure. |

The token was not present in any rendered text. A live `streamlit run` in a
browser was **not** performed.

### 6.6 Secret handling

* Six secret-bearing values were taken from
  `demo-app/scenarios/insecure/secrets/fake_secrets.env`, in memory only.
  None of them appear in any of these:
  * the SQLite dump
  * any API response
  * any JSON report under `reports/real-scan/`
* Only the boolean results of that check were printed.
* All Gitleaks runs used `--redact`.
* The API token appeared in no output.

## 7. Mocked versus real test coverage

| Layer | Automated tests (`pytest`) | This verification |
|---|---|---|
| Scanner command construction and exit-code handling | **Mocked.** `tests/test_scanners.py` patches `subprocess`/`run_command` (about 75 patch sites). `tests/test_cli.py` has about 32. | Real Gitleaks 8.30.1 and Checkov 3.4.14 executed through the adapters. |
| Parsers and normalizer | Fixture JSON (`fixtures/{gitleaks,checkov,trivy}/*.json`) | Real JSON from this run |
| Risk engine, coverage | Synthetic findings and fixtures | Real normalized findings |
| API, persistence, analytics | `TestClient` with fixture and synthetic reports (`tests/conftest.py`) | `TestClient` with live scans and real reports, on a temporary SQLite database |
| Dashboard | `AppTest` with a fake API (`tests/test_dashboard.py`) | `AppTest` with the real API and real data |
| Trivy | Mocked and fixture-based only | **Not verified.** Blocked. |
| Real scanner execution in CI | `.github/workflows/xprisk.yml` jobs `scan-gitleaks`, `scan-trivy`, `scan-checkov` (Linux runners) | Not re-run here |

No pytest test executes a real scanner binary. Real execution is covered only
by the CI scan jobs and by manual verification like this.

## 8. Real output compared with the recorded fixtures

This is the only place where fixtures appear, and only for comparison.

| Fixture | Real report | Same failed checks (check id, resource)? |
|---|---|---|
| `fixtures/checkov/terraform_clean.json` | `reports/real-scan/checkov/scenario-clean.json` | Yes, 8 = 8 |
| `fixtures/checkov/terraform_insecure.json` | `reports/real-scan/checkov/scenario-insecure.json` | Yes, 24 = 24 |

The real reports are not byte-identical to the fixtures.
`matching_fixture()` returns `None` for all of them.

## 9. Limitations

1. **Trivy was not verified.** The binary is blocked by Windows Application
   Control, and the Docker daemon was not running, so the approved
   `aquasec/trivy:0.75.0` image path could not be tried. To complete it,
   start Docker Desktop and re-run only the Trivy step.
2. **Checkov version differs from CI:** 3.4.14 locally, 3.3.22 pinned in CI.
   Results matched for the two scenario folders, but this is not proven for
   other Terraform.
3. **No Checkov severities.** Without a Prisma Cloud API key, every Checkov
   finding is MEDIUM under the normalizer's missing-severity policy.
4. **Windows Checkov paths** (`\main.tf`) give different Checkov finding ids
   than Linux CI would (§3).
5. **Clean is BLOCK** in production/internet-facing because of the 8 real
   Checkov failures. This matches the existing documentation; it is not a
   new regression.
6. **The API ran in-process** (`TestClient`), not as a `uvicorn` server.
   The dashboard was rendered with `AppTest`, not in a browser. SQLite only;
   PostgreSQL was not exercised.
7. **SonarQube** was out of scope and was not executed.
8. **The scripts used are outside the repository.** They called only public
   functions; production code, scoring, thresholds and scanner configuration
   were not modified. The only repository changes are this document, its
   entry in `docs/README.md`, and a one-line `.gitignore` entry for
   `checkov-env/`.
9. **`checkov-env/` breaks one docs test.** Because the venv sits inside the
   repository, `tests/test_docs_claims.py::test_relative_links_in_markdown_resolve`
   now scans third-party Markdown files inside it and fails on two of their
   links. The test's skip set covers `.venv` but not `checkov-env`. The fix is
   either to add it to the skip set or to move the venv out of the
   repository. Not changed here.

## 10. Reproducing

```powershell
# Gitleaks (scenario, as in CI)
gitleaks dir demo-app/scenarios/insecure --config fixtures/gitleaks/gitleaks.toml `
  --report-format json --report-path reports/real-scan/gitleaks/scenario-insecure.json `
  --redact --no-banner --exit-code 1

# Checkov (full JSON, including passed checks)
.\checkov-env\Scripts\python.exe .\checkov-env\Scripts\checkov `
  -d infrastructure/scenarios/insecure --framework terraform -o json `
  > reports/real-scan/checkov/scenario-insecure.json

# Through XPRisk: score real reports via the API (no scanner executed by the API)
# POST /risk/evaluate with {"reports": {"gitleaks": {"data_origin": "REAL", "report": <json>}, ...},
#   "context": {"environment": "production", "exposure": "internet-facing", "change_status": "new"}}

# Trivy, once Docker Desktop is running (not yet performed)
docker info
```
