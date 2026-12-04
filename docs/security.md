# XPRisk security controls

What protects XPRisk itself and the decisions it makes, where each control is
implemented and tested, and what is deliberately not covered. The details live
in the linked documents; this page is the map.

## 1. Threats considered

| Threat | Control | Where |
|---|---|---|
| Unauthenticated reads of assessments or forged writes | Scoped bearer tokens on every route except `GET /health` | §2 |
| A deployment passing the gate on fake or replayed data | REAL/FIXTURE provenance enforced by the CLI and the gate | §3 |
| A failed or missing scanner being read as "no findings" | Fail-closed coverage policy | §4 |
| A tampered or compromised CI toolchain | Pinned actions, checksum-verified scanners, read-only token | §5 |
| Secrets leaking through logs, reports or the repository | Redaction and scrubbing | §6 |
| Vulnerabilities in the deployable demo image | Minimal, digest-pinned, non-root image scanned in CI | §7 |

## 2. API authentication (Phase 13)

* Opaque random bearer tokens with `read` and/or `write` scopes and an optional
  expiry. The server stores only SHA-256 digests and compares them in constant
  time against every configured digest.
* **Fails closed at startup:** outside `APP_ENV` development/test, the
  application refuses to start without a credential; an invalid token file stops
  it in every environment.
* `401` for missing, unknown or expired tokens (indistinguishable), `403` for a
  missing scope, `429` after repeated failures per client address.
* Every decision is written to the `xprisk.audit` logger with the token's name,
  never its value.
* CORS allows only explicitly listed origins (`*` is ignored), never sends
  credentials, and never bypasses the token check.
* Not provided, by design: user accounts, SSO, JWT, roles beyond the two scopes,
  TLS termination (use uvicorn's TLS options or a reverse proxy).

Reference: [`api.md`](api.md), *Security* and *CORS*. Tests:
`tests/test_api_auth.py`, `tests/test_api_security.py`.

## 3. Data provenance

Every scanner report carries `data_origin` REAL (produced by a scanner run) or
FIXTURE (recorded or sample data). FIXTURE data:

* is refused by `evaluate` for a production deployment and can never pass the
  `gate` command;
* is detected even when mislabelled: the CLI compares each submitted report's
  canonical digest with every file under `fixtures/` and refuses a REAL report
  identical to one (an empty report is never matched, since a clean scan is
  legitimately empty);
* is kept in a separate history and never compared with REAL assessments by the
  Phase 17 analytics.

The API accepts fixture paths only from inside `fixtures/` (path traversal,
including backslash traversal on POSIX, is refused).

Reference: [`ci-cd.md`](ci-cd.md); [`historical-analytics.md`](historical-analytics.md).
Tests: `tests/test_cli.py`, `tests/test_ci_workflow.py`, `tests/test_api_security.py`.

## 4. Coverage fails closed

Each selected scanner ends as SUCCESS, NO_FINDINGS, FAILED, TIMEOUT, UNAVAILABLE
or NOT_CONFIGURED. A scanner that did not complete never counts as zero
findings: coverage becomes PARTIAL (decision at least WARNING) or NONE (BLOCK),
whatever the score. In CI every scan job uploads a `status.json` even when its
scanner failed, and a missing artifact is an operational error (exit 3) that
fails the gate. SonarQube may be skipped only while it is not configured.

Reference: [`risk-model.md`](risk-model.md); [`ci-cd.md`](ci-cd.md).
Tests: `tests/test_scanner_coverage.py`, `tests/test_ci_workflow.py`.

## 5. CI/CD pipeline

* Every third-party action is pinned to a full commit SHA.
* Gitleaks and Trivy binaries are downloaded at pinned versions and verified
  against SHA-256 checksums; Checkov is pinned and isolated in its own
  virtualenv. A failed install is recorded as a scanner failure, not skipped.
* `GITHUB_TOKEN` is read-only (`contents: read`), checkouts do not persist it,
  and the workflow runs on `pull_request`, never `pull_request_target`, so fork
  pull requests receive no secrets.
* Untrusted values (branch names) reach scripts through environment variables,
  never inline expressions.
* Exit codes are fixed: SAFE 0, WARNING 10, BLOCK 20, unapproved WARNING 11,
  operational error 3. BLOCK and errors fail the `XPRisk verdict` check; WARNING
  needs a required reviewer of the `xprisk-warning-approval` Environment, which
  the workflow verifies through the GitHub API. Pull requests never deploy.
* `actionlint` (with `shellcheck`) and `shellcheck` run as part of the test suite.

Reference: [`ci-cd.md`](ci-cd.md). Tests: `tests/test_ci_workflow.py`, `tests/test_cli.py`.

## 6. Secrets handling

Gitleaks runs with `--redact`; the CLI scrubs known secret values before writing
`status.json`; SonarQube credentials come from repository secrets and are never
echoed; token values never appear in logs, responses or the OpenAPI schema. The
repository contains only obviously fake secrets, inside the deliberately
insecure demonstration scenario.

## 7. The deployable demo image

`demo-app/Dockerfile` builds from Chainguard's Python images pinned by digest.
The runtime image has no shell, package manager, pip or setuptools, runs as uid
65532, and keeps the application code read-only to that user. CI's default
(`app`) scenario builds this image and scans it with Trivy, scans its Dockerfile
with Checkov and its source with Gitleaks. Measured locally on 2026-12-04: 0
advisories, 0 failed checks, 0 leaks, SAFE ([`ci-cd.md`](ci-cd.md) §7). The
`clean` and `insecure` scenarios are deliberately vulnerable demonstration
targets and always BLOCK.

## 8. Known gaps

* **Not yet verified on GitHub:** the SAFE and WARNING paths, the PostgreSQL
  test job, and the `app` scenario as default. Only BLOCK has run there.
* **Branch protection** requiring `XPRisk verdict`, and the
  `xprisk-warning-approval` Environment's required reviewers, must be configured
  by the repository owner; the workflow cannot create them.
* The failure limit is per process and in memory: it resets on restart and is not
  shared between replicas.
* SonarQube has never run against a live instance.
* The risk model is an uncalibrated heuristic and a single CRITICAL finding can
  score SAFE ([`calibration-methodology.md`](calibration-methodology.md),
  [`risk-model.md`](risk-model.md) §7.2).
* No dependency-update automation (for example Dependabot) and no signed
  release artifacts.
