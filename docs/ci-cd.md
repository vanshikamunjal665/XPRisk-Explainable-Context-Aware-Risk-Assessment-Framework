# XPRisk in CI/CD: the pipeline and the deployment gate

Sprint 6, Phases 15-16. This document covers the CLI (`backend/app/cli.py`), the
GitHub Actions workflow (`.github/workflows/xprisk.yml`), the repository settings
the owner must configure by hand, and what has and has not been validated.

## 1. The CLI

```
python -m backend.app.cli evaluate            submit scanner reports, write the JSON assessment
python -m backend.app.cli record-scan         record one CI scanner run (status.json + report.json)
python -m backend.app.cli gate                re-check an assessment report and enforce its decision
python -m backend.app.cli verdict             combine the gate and approval job results
python -m backend.app.cli sonarqube-issues    save a SonarQube project's open issues as a report
python -m backend.app.cli verify-environment  check that a GitHub Environment requires a reviewer
```

`evaluate` sends the reports to the existing `POST /risk/evaluate` endpoint. By
default it runs that endpoint **in-process**: the FastAPI application is built in
the CLI's own process and called directly, with the same validation, scoring,
coverage policy and persistence as the server, and no network port opened.
With `--api-url` it talks to a running API over HTTP instead. Nothing in the CLI
computes a score or a decision.

### Exit codes

| Code | Meaning |
|---|---|
| **0** | SAFE (for `verdict`: the deployment may proceed) |
| **2** | Usage error: invalid arguments |
| **3** | Operational error: missing, malformed or tampered report or artifact; API refused or unreachable; FIXTURE data in a gate; inconsistent report. **Never a decision.** |
| **10** | WARNING: manual approval required |
| **11** | `verdict` only: WARNING was not approved |
| **20** | BLOCK: the deployment must not proceed |

Only 0 means SAFE. A Python crash exits 1, which is not a decision either. An
operational error still writes a JSON report with `"status": "error"`, and the
gate refuses that report.

### Examples

```bash
# Reports you already have (REAL scanner output), production context:
python -m backend.app.cli evaluate \
  --report gitleaks=gitleaks.json --report trivy=trivy.json --report checkov=checkov.json \
  --expect gitleaks,trivy,checkov \
  --data-origin REAL --environment production --exposure internet-facing \
  --commit "$(git rev-parse HEAD)" --output xprisk-assessment.json
echo "exit $?"   # 0 SAFE, 10 WARNING, 20 BLOCK, 3 error

# A scanner that ran but did not finish counts against coverage:
python -m backend.app.cli evaluate --report gitleaks=gitleaks.json --failed trivy=TIMEOUT:"600 s limit" \
  --data-origin REAL --environment staging --exposure internal

# Against a running API instead of in-process:
python -m backend.app.cli evaluate ... --api-url http://127.0.0.1:8000

# Enforce a report produced earlier (exit codes as above):
python -m backend.app.cli gate --report xprisk-assessment.json --expect-commit "$(git rev-parse HEAD)"
```

### REAL and FIXTURE

* `--data-origin` has no default. You must say whether the reports are REAL
  scanner output or FIXTURE sample data.
* A report that is identical (as canonical JSON) to a file in `fixtures/` is
  refused as REAL. An empty report (`[]`) is exempt, because that is what a
  genuinely clean Gitleaks run prints.
* FIXTURE data is refused outright for a `production` assessment.
* `gate` refuses any report containing FIXTURE data unless `--allow-fixture` is
  given, and refuses it in production even then. The workflow never passes
  `--allow-fixture`.

### The gate decision

The report carries XPRisk's own `decision` unchanged: the more restrictive of the
score band and the scanner-coverage floor (default PARTIAL -> WARNING,
NONE -> BLOCK). `gate_decision` is the same value, with one exception: if the
coverage policy were configured to return SAFE for incomplete coverage
(`XPRISK_COVERAGE_PARTIAL_DECISION=SAFE`), the gate asks for approval (WARNING)
instead. With the default policy that never triggers. The risk-scoring formula
is not modified.

### The assessment report

`xprisk-assessment.json` (schema `xprisk.assessment/v1`) contains:

* `status` (`ok` or `error`), `exit_code`, `gate_decision`, `gate_reasons`
* `decision`, `score_decision`, `risk_score`, `base_score`, `finding_count`
* `coverage`: level, completed, incomplete with each scanner's status, and the policy
* `scanners`: for each scanner, its status as recorded by the CI job and by the
  API, the report path, the report's SHA-256, the parsed finding count, the
  target, the tool version and any error
* `data_origins` (scanner -> `REAL`/`FIXTURE`), `source`, `context`, `branch`, `commit_id`
* `thresholds`, `distance_to_edges`, `uplift`, `settings_snapshot` (read back from `GET /risk/{id}`)
* `explanation` (headline, summary, derivation, top contributors), `recommendation`
* `model_limitations`, the three known weaknesses listed in section 7

## 2. Workflow structure

```
tests ─────────────────────────────────────────────┐
scan-gitleaks ─┐                                    │
scan-trivy ────┼─> evaluate ─> gate ─┬─────────────>├─> verdict ─> deploy
scan-checkov ──┤   (REAL only)       └─> warning-   │   (required   (placeholder,
scan-sonarqube ┘                         approval ──┘    check)      main only)
```

| Job | Name in the Checks list | What it does |
|---|---|---|
| A `tests` | Tests and comparative-study check | Starts a PostgreSQL 16 service (pinned by digest, health-checked, bound to `127.0.0.1`), `pip install -r requirements-dev.txt`, confirms PostgreSQL accepts connections, runs `pytest` on SQLite **and** PostgreSQL (`XPRISK_REQUIRE_POSTGRES_TESTS=1` fails the run if the PostgreSQL cases cannot run), then `xprisk_comparative.py --check` |
| B `scan-*` | Scan: Gitleaks / Trivy / Checkov / SonarQube | Install the pinned scanner, run it through `tools/ci/scan.sh` under a time limit, upload `xprisk-scan-<scanner>` (`status.json`, plus `report.json` if the scan completed) |
| C `evaluate` | XPRisk evaluation | Download all `xprisk-scan-*` artifacts and run `cli evaluate --data-origin REAL --expect gitleaks,trivy,checkov,sonarqube`; upload `xprisk-assessment` |
| D `gate` | XPRisk deployment gate | Download the assessment and run `cli gate --expect-commit $GITHUB_SHA --warning-ok` |
| `warning-approval` | XPRisk WARNING approval | Runs only for WARNING; waits on the `xprisk-warning-approval` Environment, then confirms the Environment really requires a reviewer |
| `verdict` | **XPRisk verdict** | Always runs. Passes only for SAFE, or for WARNING with an approval. Make this the required status check |
| `deploy` | Deploy (placeholder, no target yet) | Runs after a passing verdict on `main` only. It deploys nothing: no cloud infrastructure is configured in this sprint |

The tests and the scans run in parallel. The gate needs both the tests and the
evaluation, so failing tests also stop the deployment.

### Scanner integrations

| Scanner | Version | Install | Completed when | Target (`clean` / `insecure` / `app`) |
|---|---|---|---|---|
| Gitleaks | 8.30.1 | Release tarball, SHA-256 verified | exit 0 (no leaks) or 1 (leaks) | `demo-app/scenarios/<s>` / same / `demo-app/app` |
| Trivy | 0.75.0 | Release tarball, SHA-256 verified | exit 0 (`--exit-code 0`) | Image built from `Dockerfile.clean` / `Dockerfile.vulnerable` / `demo-app/Dockerfile` (the deployable demo application image) |
| Checkov | 3.3.22 | `pip install checkov==3.3.22` in its own virtualenv | exit 0 (`--soft-fail`) | `infrastructure/scenarios/<s>` (Terraform) / same / `demo-app/Dockerfile` (dockerfile) |
| SonarQube | SonarQube Server or SonarCloud (`SONAR_HOST_URL=https://sonarcloud.io`); SonarCloud requires `SONAR_ORGANIZATION` (passed as `-Dsonar.organization`) plus `SONAR_PROJECT_KEY` | `SonarSource/sonarqube-scan-action` (SHA-pinned), then `cli sonarqube-issues` | issues fetched after the server/cloud finishes the analysis | the repository, excluding `fixtures/`, `reports/` and `tests/` |

These versions are the ones used for the recorded runs in `fixtures/`. Gitleaks
uses `fixtures/gitleaks/gitleaks.toml`, which is real configuration despite its
location (see the comment at the top of that file). Gitleaks runs with
`--redact`, so the report never contains the matched values.

The target set comes from the `scenario` input of a manual run, otherwise from
the `XPRISK_SCENARIO` repository variable, otherwise `app` (the deployable demo
application). `clean` and `insecure` are demonstration targets for manual runs.

**Statuses** (`tools/ci/scan.sh` -> `record-scan`):

| Outcome | Status | Effect |
|---|---|---|
| Completed, findings | `SUCCESS` | report evaluated |
| Completed, none | `NO_FINDINGS` | report evaluated |
| Exceeded `XPRISK_SCAN_TIMEOUT` (600 s), exit 124/137 | `TIMEOUT` | counts against coverage |
| Not installed or not executable, exit 126/127 | `UNAVAILABLE` | counts against coverage |
| Install or image build failed (recorded as exit 125), or any other exit code | `FAILED` | counts against coverage |
| Completed but the report is missing or does not parse | `MALFORMED` | counts against coverage |
| SonarQube secrets not set | `NOT_CONFIGURED` | not part of the assessment, unless `XPRISK_REQUIRE_SONARQUBE=true`, in which case it is an operational error |
| No artifact at all (the job could not record anything) | | operational error (exit 3), the gate fails closed |
| `report.json` changed after recording (SHA-256 mismatch), manifest from another commit, report path in the manifest, unknown status | | operational error |

A scanner can therefore never disappear and leave the impression of a clean scan.

## 3. SAFE, WARNING and BLOCK

| XPRisk decision | gate | warning-approval | verdict | Workflow |
|---|---|---|---|---|
| SAFE | passes | skipped | passes | green; `deploy` runs on `main` |
| WARNING | passes, `decision=WARNING` | **waits for a required reviewer** | passes only if approval succeeded (exit 11 otherwise) | waits, then green or red |
| BLOCK | **fails** (exit 20) | skipped | fails (exit 20) | red |
| Operational error | evaluate or gate fails (exit 3) | skipped | fails (exit 3) | red |
| Tests fail | skipped | skipped | fails (gate result `skipped`) | red |

Incomplete coverage cannot allow a deployment by accident. PARTIAL coverage
gives at least WARNING, so a human must approve. NONE gives BLOCK. A missing
artifact is an error.

**Rejected approval.** A reviewer who rejects the deployment fails
`warning-approval`, so the verdict fails with exit 11.

**Pull requests.** On a PR the gate, the approval and the verdict all run. The
deployment placeholder does not. Make **XPRisk verdict** a required check, and a
WARNING PR cannot merge until a reviewer approves the run.

**The deployment condition.** `deploy` runs only when
`needs.verdict.result == 'success'` on a push to `main`. The condition names the
verdict's result explicitly. Without a status function GitHub adds an implicit
`success()` that also looks at `warning-approval`, which is skipped on every
SAFE run, so a SAFE verdict would never have reached `deploy`. BLOCK and errors
fail the verdict, so they never reach it either way
(`tests/test_ci_workflow.py::test_job_graph_deploys_only_after_a_passing_verdict`
evaluates the workflow's real `if:` expressions for every outcome).

## 4. GitHub settings the owner must configure

None of this can be done from the workflow file. Referencing an environment in
a job **does not** create an approval rule: an environment without protection
rules is created automatically on first use and lets jobs run straight away.
The `warning-approval` job therefore checks the rule through the GitHub API and
fails if no reviewer is required, so an unconfigured repository fails closed on
WARNING. It never auto-approves.

### 4.1 The approval environment (required for WARNING)

*Settings -> Environments -> New environment*, named exactly
**`xprisk-warning-approval`**:

1. **Required reviewers.** Tick it and add the people or teams who may approve
   (up to 6). One approval releases the job.
2. **Prevent self-review.** Tick it, so the person who pushed cannot approve
   their own WARNING.
3. **Allow administrators to bypass configured protection rules.** Untick it.
   Otherwise an admin can skip the approval.
4. **Deployment branches and tags.** Leave *No restriction* if PRs should be
   approvable: PR runs use `refs/pull/<n>/merge`, which a "selected branches"
   rule would refuse. If you restrict it to `main`, WARNING on a PR can never
   be approved, and the verdict stays red.
5. Optional: a **wait timer** adds a delay before reviewers can act.

**Plan requirement.** Required reviewers on environments are available for
public repositories on every plan, but for **private** repositories only on paid
plans (GitHub Pro, Team or Enterprise). On a private repository on GitHub Free
this rule cannot be configured. The approval job will then fail on every
WARNING. That is fail-closed, but it means WARNING can never be approved.

**API check.** `verify-environment` reads
`GET /repos/{owner}/{repo}/environments/xprisk-warning-approval` with the job's
`GITHUB_TOKEN` (`actions: read`). If your organisation's token policy makes that
endpoint return 403, add a fine-grained token with read access to the
repository's environments as the secret `XPRISK_ENVIRONMENT_READ_TOKEN`; the job
uses it instead. Until then the check fails closed.

### 4.2 Branch protection (required to make the gate binding)

*Settings -> Rules -> Rulesets* (or *Branches -> Branch protection rules*) for `main`:

1. Require a pull request before merging.
2. **Require status checks to pass:** add **`XPRisk verdict`**. Also add
   `Tests and comparative-study check` if you want test failures to block
   merging independently. Checks appear in the list after the workflow has run
   once.
3. Require branches to be up to date before merging.
4. Add a `CODEOWNERS` rule and require code-owner review for
   `.github/`, `tools/ci/`, `backend/app/cli.py` and `fixtures/gitleaks/gitleaks.toml`.
   A pull request runs the workflow file *from the PR*, so without code-owner
   review a PR could weaken its own gate.

### 4.3 Actions settings

*Settings -> Actions -> General*:

* **Workflow permissions:** *Read repository contents permission*. The workflow
  also declares `contents: read` itself.
* **Fork pull request workflows:** require approval for first-time or all
  outside contributors.
* Optionally, allow only actions from GitHub and verified creators, plus
  `SonarSource/sonarqube-scan-action`.

### 4.4 Secrets and variables

| Name | Kind | Purpose |
|---|---|---|
| `SONAR_TOKEN` | secret | SonarQube/SonarCloud token (analysis plus `api/issues/search`) |
| `SONAR_HOST_URL` | secret | SonarQube Server URL (e.g. `https://sonarqube.example.com`) or SonarCloud `https://sonarcloud.io` |
| `SONAR_PROJECT_KEY` | variable | SonarQube project key (SonarCloud project key when using SonarCloud) |
| `SONAR_ORGANIZATION` | variable | SonarCloud organization key (required when the analysis is run with `-Dsonar.organization`; for SonarCloud, set to the organization key such as `vanshikamunjal665`) |
| `XPRISK_REQUIRE_SONARQUBE` | variable | `true`: a missing SonarQube configuration is an error rather than "not configured" |
| `XPRISK_SCENARIO` | variable | default target set: `app` (default), `clean` or `insecure`. Leave it unset unless a different default is wanted |
| `XPRISK_ENVIRONMENT` | variable | scoring context for pushes and manual runs (default `production`; PRs use `staging`) |
| `XPRISK_EXPOSURE` | variable | `internet-facing` (default) or `internal` |
| `XPRISK_ENVIRONMENT_READ_TOKEN` | secret, optional | see 4.1, API check |

**No XPRisk API token is needed, and none is configured.** The evaluation job
runs the API in-process (`python -m backend.app.cli evaluate` without
`--api-url`). It does not set `APP_ENV`, so the application is in development
mode and nothing crosses a network. That makes the in-process application
unauthenticated, which is safe only because it never listens on a port. If you
change the job to send to a served API with `--api-url`, store that server's
token as a repository secret named `XPRISK_API_TOKEN` and pass it through
`env:` only (`XPRISK_API_TOKEN: ${{ secrets.XPRISK_API_TOKEN }}`). The CLI then
sends it as a bearer header and scrubs it from everything it prints. Make it a
dedicated named token in the server's `XPRISK_API_TOKENS_FILE`, for example
`ci` with scopes `read` and `write` (evaluate, then read the result back) and an
expiry. It then appears by name in the audit log and can be rotated or revoked
without touching other clients or restarting the API. Never write the value in
the workflow.

Fork pull requests receive no secrets, so SonarQube is `NOT_CONFIGURED` there,
which is an error when `XPRISK_REQUIRE_SONARQUBE=true`.

## 5. Inspecting the assessment

* **Run summary:** the evaluation job writes a Markdown table to the run's
  Summary page: score, both decisions, gate decision, coverage, each scanner's
  status, origin and finding count, the headline, the action and the model
  limitations.
* **Artifacts:** `xprisk-assessment` (kept 90 days) holds
  `xprisk-assessment.json`. Each `xprisk-scan-<scanner>` (30 days) holds the raw
  report and its `status.json`. Download them from the run page, or:

  ```bash
  gh run download <run-id> -n xprisk-assessment
  python -m json.tool xprisk-assessment.json | less
  python -m backend.app.cli gate --report xprisk-assessment.json   # same checks the gate ran
  ```
* **Logs:** each scan job prints the scanner version, exit code, stderr tail and
  recorded status.
* **Why a gate decided what it did:** the gate prints, and writes to its job
  Summary, the score derivation (raw risk, normalised base score, context
  multipliers, thresholds, coverage rule), every scanner's status, origin and
  finding count, the severity breakdown, raw risk per category, the most
  influential findings and the recommended action. It also raises one
  annotation on the check (error for BLOCK, warning for WARNING, notice for
  SAFE), so the reason shows on the pull request without opening the log.
  Finding text comes from scanned code and is reduced to single printable lines
  first, so it cannot inject workflow commands.
* **The verdict** prints the policy result (decision, assessment id, score,
  coverage), the gate and approval job results, and whether deployment is
  allowed. The score, id and coverage are reported only and never affect the
  verdict.
* The assessment is stored in a throwaway SQLite database on the runner
  (`$RUNNER_TEMP/xprisk-ci.db`), not in a shared database. The report artifact
  is the durable record.

## 6. Security notes and limitations

* **Pinned supply chain.** Every action is pinned to a full commit SHA, with the
  tag as a comment. Gitleaks and Trivy are downloaded at pinned versions and
  checked against the published SHA-256. Checkov is version-pinned, but its
  dependencies are resolved by pip without hash pinning. SonarQube's scanner CLI
  is downloaded and GPG-verified by the SonarSource action.
* **Tokens.** `GITHUB_TOKEN` is read-only, and checkouts do not keep it
  (`persist-credentials: false`). Secrets reach steps only through `env`, never
  inside `run:` scripts. The CLI scrubs known secret values (`SONAR_TOKEN`,
  `XPRISK_API_TOKEN`, `GITHUB_TOKEN`), bearer headers and URL credentials from
  everything it prints or writes.
* **Script injection.** Branch names and other untrusted values reach scripts
  through environment variables only. A test runs the evaluation step with the
  branch name `feature/$(touch pwned)` and checks that nothing is executed.
* **No exposed API.** The pipeline never starts the XPRisk API as a server.
  `--api-url` sends the same requests to a running server. When the server was
  started with `XPRISK_API_TOKEN`, it requires that token as a bearer header
  and the CLI sends it from the same variable (`docs/api.md`, *Security*). The
  in-process path presents it too, so setting the variable in a job does not
  break the gate.
* **The workflow can be edited by a PR.** See 4.2: code-owner review on the
  workflow and CI scripts is what stops a PR from pointing scanners at an empty
  directory.
* **Targets are demo targets.** The scanners scan the demo scenarios or the
  demo application, not a production artifact. To gate a real service, change
  the targets in the scan jobs.
* **One commit, one assessment.** Artifacts are bound to `$GITHUB_SHA`. The gate
  refuses a report made for another commit, and the evaluation refuses scan
  artifacts recorded for another commit.

## 7. Model limitations (not hidden)

The gate enforces the configured XPRisk decision exactly. These are properties
of that decision, not of the pipeline:

1. **A single CRITICAL secret can be SAFE.** One Gitleaks `private-key`
   finding, with full coverage, in `production` / `internet-facing`, scores
   **29.33 -> SAFE** (`tests/test_cli.py::test_known_limitation_a_single_critical_secret_is_safe_and_the_gate_enforces_it`).
   The gate lets it through, because that is the model's decision.
2. **Large Trivy scans saturate at 100.** Both demo images score 100, so the
   score cannot rank them.
3. **No established predictive accuracy.** The comparative study
   (`reports/comparative_study_results.json`) does not show better accuracy than
   simpler baselines, and the thresholds are not calibrated against incident
   data.

**What this means for the shipped targets.** Measured with the recorded scanner
output of the same versions:

| Target set | Expected result | Why |
|---|---|---|
| `clean` | **BLOCK** | the hardened image's 283 Trivy advisories saturate the score at 100. The hardened Terraform's 8 Checkov failures alone score 72.32, also above the 70 BLOCK threshold |
| `insecure` | **BLOCK** | 100 |
| `app` | **SAFE** (measured locally 2026-12-04 with Trivy's database of that day, not yet on GitHub) | Gitleaks on `demo-app/app`: 0 leaks. Checkov on `demo-app/Dockerfile`: 37 passed, 0 failed. Trivy on the image built from `demo-app/Dockerfile` (Chainguard Python runtime, pinned by digest): 30 OS packages and 7 Python packages inventoried, 0 advisories. Score 0, coverage FULL. Before the image was hardened (Debian `python:3.12-slim`) the same scan found 232 advisories, raw risk 984, BLOCK. SAFE needs raw risk below about 13 and one HIGH container advisory is 8.4, so a single new advisory in the base image can move `app` to WARNING; that is the gate reporting a real change, not a fault |

So the default target set (`app`) is expected to be SAFE while the image's base
carries no known advisories, and the `clean` and `insecure` demonstration
targets are expected to **BLOCK**. Those BLOCKs are the honest output of the
current model on those targets, not a pipeline fault.

## 8. Testing the workflow with a sample pull request

Prerequisites: sections 4.1 and 4.2 are done, and the workflow has run once on
`main` (so the check names exist).

1. **BLOCK (demonstration targets).** Run the workflow manually (Actions -> xprisk ->
   Run workflow) with scenario `insecure` or `clean`. Expected: four scan jobs green, `XPRisk evaluation` green, its
   Summary showing BLOCK, `XPRisk deployment gate` red (exit 20),
   `XPRisk verdict` red, and the `deploy` job skipped.
2. **SAFE or WARNING (default `app` targets).** Open any small PR against `main`,
   for example a README edit. Read the decision on the evaluation's Summary page.
   * If SAFE: the gate is green, approval is skipped, the verdict is green, and the PR can merge.
   * If WARNING: `XPRisk WARNING approval` shows **Waiting** and reviewers get a
     review request. Approve it, and the verdict turns green. Reject it on
     another run, and the verdict fails with exit 11.
3. **Force a WARNING with a test secret.** On a branch, add a file to
   `demo-app/app/` containing the two obviously fake secrets from
   `demo-app/scenarios/insecure/secrets/fake_secrets.env`, and open a PR. Two secrets alone score **51.36 -> WARNING** in
   staging or production. A single private key alone scores SAFE (limitation 1).
   Do not merge this PR.
4. **Coverage.** On a PR branch, change `XPRISK_SCAN_TIMEOUT` to `"1"` in the
   workflow. The scanners time out: coverage is PARTIAL, so at least WARNING,
   or NONE, so BLOCK. Every timed-out scanner appears as `TIMEOUT` in the
   Summary.
5. **Unconfigured environment.** On a fork or test repository without the
   environment rule, a WARNING run fails `XPRisk WARNING approval` with
   "has no required reviewers", and the verdict stays red.
6. **Manual run.** *Actions -> xprisk -> Run workflow* lets you choose `scenario`
   and `environment` for one run.

## 9. What has and has not been validated

Validated locally (Windows, this repository):

* The CLI end to end through the real endpoint: SAFE/WARNING/BLOCK exit codes,
  operational errors, coverage, provenance, report contents, HTTP and
  in-process transports, the gate, the verdict, the SonarQube issue fetch and the
  environment check against mocked GitHub/SonarQube APIs (`tests/test_cli.py`).
* The workflow's own `evaluate`, `gate` and `verdict` scripts executed with bash
  against SAFE, WARNING, BLOCK, PARTIAL, missing, corrupt and stale artifacts,
  and `tools/ci/scan.sh` against stand-in scanners for every status, including a
  real time-out (`tests/test_ci_workflow.py`).
* **Real Gitleaks 8.30.1** through `tools/ci/scan.sh`: `demo-app/scenarios/clean`
  gives NO_FINDINGS, and `demo-app/scenarios/insecure` gives 2 redacted findings.
  The evaluate and gate chain then ran on those real artifacts.
* A scanner the machine cannot execute (Trivy blocked by the local application
  control policy, exit 126) was recorded as UNAVAILABLE. Coverage became
  PARTIAL, the decision WARNING, and the verdict refused it without approval.

Observed on GitHub (run 47279023590, pull request, 2026-12-04, default `clean`
targets, `staging` context, SonarQube not configured):

* The `tests` job passed on the Linux runner (the full suite on SQLite; the
  PostgreSQL service was added afterwards and has not run on GitHub yet).
* All four scan jobs and the evaluation passed with REAL scanner output. Trivy
  and Checkov ran live, which also exercised the Docker image build and the
  Trivy vulnerability database download: coverage could not have been FULL
  otherwise. The evaluation returned BLOCK, score 100.0, coverage FULL (Gitleaks,
  Trivy, Checkov; SonarQube allowed to be skipped), as section 7 predicts.
* The gate failed with exit 20. Its `decision=BLOCK` output reached the verdict
  job even though the gate job failed, and the verdict failed with exit 20.
  `warning-approval` and `deploy` were skipped.

**Not been validated** (they need GitHub or tools this machine could not run):

* A SAFE run on `main` reaching `deploy`, a WARNING run waiting for approval,
  and concurrency on GitHub-hosted runners.
* The Environment approval pause, a reviewer's approval or rejection, and the
  `verify-environment` call with a real `GITHUB_TOKEN`.
* SonarQube against a real server (not configured in the repository yet).
* The `tests` job with its PostgreSQL service on GitHub.
* `actionlint`: the workflow was checked by the structural tests in
  `tests/test_ci_workflow.py`, not by actionlint.

BLOCK enforcement has now been shown on GitHub (run 47279023590). Until a run has
also shown a WARNING waiting for and honouring an approval, and a SAFE run on
`main` reaching `deploy`, treat those two paths as **designed and locally
tested, not proven on GitHub**.
