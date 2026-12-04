# Generated Reports

This directory holds **generated** output and is git-ignored (see `.gitignore`),
with the exception of this file, `.gitkeep` and the two research artefacts
marked **Committed** below.

| File | Produced by | Notes |
|---|---|---|
| `gitleaks-report.json` | Gitleaks | Native Gitleaks JSON, unmodified |
| `trivy-report.json` | Trivy | Native Trivy JSON, unmodified |
| `checkov-report.json` | Checkov | Native Checkov JSON, unmodified |
| `sonar-report.json` | XPRisk SonarQube client | Raw API response, unmodified |
| `scan-<deployment_id>.json` | XPRisk | Full scan record: status, timings, normalized findings, contributions |
| `performance_results.json` | `xprisk_performance.py` | Phase 20 measurements. **Committed**: the source of the tables in `docs/performance.md`, which `tests/test_performance.py` regenerates and compares. Machine-specific timings, so it is not checked for staleness |
| `comparative_study_results.json` | `xprisk_comparative.py` | Phase 9. **Committed** — see below |

## `comparative_study_results.json` is committed

This file is the exception to the rule below, and deliberately so.

It holds the comparative study (report version 2, rebuilt in Sprint 2 / A6): nine
finding sets scored under four policies across four deployment contexts. The
policies are a severity-only score (S), a context-neutral severity × category
score (C), the production context-aware XPRisk score (X) and a severity gate (G),
plus label-free metrics. It is small, fully deterministic, written with LF line
endings, contains no paths or digests, and it is **evidence for the claims made in
`docs/risk-model.md` §9**. `python xprisk_comparative.py --check` exits non-zero
if it is stale, and `tests/test_comparative_study.py` checks it against both a
fresh run and the §9 tables.

That last point is why it is tracked. Methodology Step 4 requires a comparative
analysis, and an analysis whose numbers cannot be checked is an assertion rather
than a result. Anyone can re-run `xprisk_comparative.py` and diff the output
against the committed file to confirm the model behaves as documented.

Regenerate with:

```powershell
.\.venv\Scripts\python.exe xprisk_comparative.py
```

## Why the other files are not committed

1. **Size.** A Trivy JSON report is routinely tens of megabytes. Committing one
   per scan would make the repository unusable within a few runs.
2. **Environment specificity.** Reports record absolute paths, image digests and
   vulnerability-database versions that are specific to one machine.
3. **Secret fragments.** Even with redaction enabled, a Gitleaks report is
   derived from matched secret material. It does not belong in version control
   under any circumstances.

Raw scanner output is preserved rather than discarded because the
normalization layer is designed to be lossless: a report kept on disk can be
re-normalized later under an improved mapping without re-running any scan.

## Reproducing a scan

```powershell
curl.exe -X POST http://127.0.0.1:8000/scan `
  -H "Content-Type: application/json" `
  -d '{"target_path": "./demo-app", "environment": "production", "internet_exposed": true}' `
  -o reports\scan-latest.json
```