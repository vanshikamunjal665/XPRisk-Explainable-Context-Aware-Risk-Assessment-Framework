# Performance measurement (Phase 20)

How long XPRisk's own work takes, measured on the unchanged code. The harness is
[`xprisk_performance.py`](../xprisk_performance.py); the raw results are
[`reports/performance_results.json`](../reports/performance_results.json). The
tables below are generated from that file
(`python xprisk_performance.py --markdown reports/performance_results.json`),
and `tests/test_performance.py` fails if they drift apart.

## Method

* **Same code paths as production.** The in-memory cases call the functions
  `ScanService.evaluate` composes: the scanners' own parsers, `normalize_collection`,
  `RiskEngine.assess`, `evaluate_coverage`, `build_explanation` and
  `build_recommendation`, with the documented default settings. The end-to-end
  cases call the real FastAPI application through `TestClient`. Nothing is mocked.
  The atomic save and the lifecycle step are timed by wrapping them on one service
  instance; arguments, results and exceptions pass through unchanged.
* **Inputs.** The recorded fixture sets used by the comparative study:
  `insecure` (Trivy 651, Checkov 24, Gitleaks 2, SonarQube 2 = 679 findings) and
  `clean` (Trivy 283, Checkov 8 = 291 findings), scored as production /
  internet-facing / new. The scaling cases replicate the recorded Trivy report 1,
  2, 4 and 8 times under distinct targets; they are **synthetic** and labelled so.
* **History.** The end-to-end case stores 30 assessments in one stream (same
  project, branch, environment and source), so every assessment after the first
  is compared with a baseline (`latest_comparison_status: COMPARED` in the
  report), exercising the Phase 17 lifecycle step on every request.
* **Statistics.** Warm-up runs are discarded. Median and p95 (nearest rank) of
  wall-clock time (`time.perf_counter`). The sample sizes are in the tables.

## Results

<!-- generated:start -->
Measured 2026-12-04T12:57:25+00:00 on Windows-11-10.0.26300-SP0, AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD, 16 logical CPUs, CPython 3.12.10 (FastAPI 0.142.2, SQLAlchemy 2.1.3). In-memory cases: 30 measured runs after 3 warm-up runs. Times in milliseconds, median | p95.

**1. Pipeline stages, in memory (FIXTURE data; stage columns are medians)**

| Workload | Findings | Parse | Normalize | Score | Coverage | Explain | Total median | Total p95 |
|---|---|---|---|---|---|---|---|---|
| insecure | 679 | 8.97 | 15.51 | 5.36 | 0.02 | 2.46 | 38.0 | 52.6 |
| clean | 291 | 4.14 | 6.89 | 2.57 | 0.02 | 1.01 | 15.7 | 19.2 |

**2. Scaling, parse to explain (SYNTHETIC: the recorded Trivy report replicated)**

| Copies | Findings | Median | p95 | Median per finding (us) |
|---|---|---|---|---|
| 1 | 651 | 36.3 | 90.7 | 55.8 |
| 2 | 1302 | 74.0 | 132.2 | 56.8 |
| 4 | 2604 | 204.5 | 283.9 | 78.5 |
| 8 | 5208 | 335.0 | 423.0 | 64.3 |

**3. End to end `POST /risk/evaluate` (30 sequential assessments of 679 findings in one history stream)**

| Measure | SQLite 3.49.1 median | p95 | PostgreSQL 16.2 median | p95 |
|---|---|---|---|---|
| first assessment (no baseline) | 804.9 | - | 1204.0 | - |
| request, with a baseline | 814.3 | 988.1 | 1294.2 | 1446.0 |
| of which: atomic save | 403.4 | 569.0 | 397.5 | 572.0 |
| of which: lifecycle step | 323.9 | 468.1 | 822.3 | 958.0 |

**4. Read endpoints after that history (30 requests each)**

| Endpoint | SQLite 3.49.1 median | p95 | PostgreSQL 16.2 median | p95 | Response |
|---|---|---|---|---|---|
| `GET /deployments?limit=50` | 10.6 | 19.7 | 16.7 | 22.4 | 12,005 B |
| `GET /deployments/{latest}` | 7.3 | 9.9 | 7.8 | 10.8 | 2,530 B |
| `GET /deployments/{latest}/findings?limit=100` | 16.5 | 20.9 | 19.7 | 23.2 | 113,824 B |
| `GET /risk/{latest}` | 64.6 | 163.4 | 79.6 | 190.1 | 16,362 B |
| `GET /explanation/{latest}` | 73.0 | 165.3 | 80.9 | 177.9 | 8,222 B |
| `GET /findings?limit=100` | 27.7 | 38.3 | 42.1 | 72.4 | 127,207 B |
| `GET /trends` | 12.1 | 16.0 | 14.7 | 19.0 | 6,022 B |
| `GET /analytics/overview` | 34.5 | 48.5 | 31.2 | 39.4 | 794 B |
| `GET /analytics/findings/lifecycle?limit=50` | 12.4 | 14.3 | 17.3 | 20.0 | 27,631 B |
| `GET /analytics/risk-trends` | 22.0 | 28.5 | 26.8 | 33.0 | 16,354 B |
| `GET /analytics/scanners` | 41.1 | 64.6 | 40.3 | 46.5 | 11,704 B |
| `GET /analytics/assessments/{latest}/comparison` | 26.9 | 44.0 | 27.1 | 34.8 | 41,583 B |
<!-- generated:end -->

## What the numbers show

1. **Scoring is a small part of an assessment.** Parsing, normalizing, scoring,
   coverage and explanation of 679 findings take about 38 ms in memory. A complete
   `POST /risk/evaluate` takes about 0.8 s on SQLite and 1.3 s on PostgreSQL;
   almost all of it is the atomic save (about 0.4 s on both) and the Phase 17
   lifecycle step.
2. **Cost grows roughly linearly with finding count.** From 651 to 5,208 findings
   the median cost per finding stayed between about 56 and 79 µs. No super-linear
   growth was observed in this range; the spread between points is within the
   run-to-run variation seen in the p95 column.
3. **The lifecycle step is about 2.5 times slower on PostgreSQL than on SQLite**
   (median 822 ms against 324 ms for 679 findings). This was measured, not
   explained: a plausible cause is one database round trip per statement over
   TCP, which an embedded SQLite file does not pay, but it has not been profiled.
   The lifecycle logic is a protected Phase 17 area, so it is reported here and
   not changed.
4. **Reads are fast except the two that rebuild an explanation.** Every read
   endpoint has a median under 45 ms. `GET /risk/{id}` and
   `GET /explanation/{id}` take 65–81 ms median with a p95 up to about 190 ms,
   because they rebuild the ranked explanation from the stored contributions
   rather than store it pre-rendered (README, explainability).
5. **In CI, XPRisk adds about a second per assessment.** The scanner jobs are
   not measured here (see below); their duration is in each run's job log.

## Limitations

* One Windows 11 workstation, measured with other software running (a Streamlit
  development server and Docker Desktop were active). The numbers are not
  portable and say nothing about a Linux runner or a server.
* PostgreSQL is a local PostgreSQL 16.2 (`pgserver`) reached over loopback TCP,
  untuned; CI uses PostgreSQL 16.16 in a container.
* Requests are sequential from one in-process client: no concurrency, no load,
  no network latency, no TLS. Throughput under load is not measured.
* Scanner execution time (Trivy, Checkov, Gitleaks, SonarQube) is not measured:
  it depends on the target, the network and the vulnerability database, not on
  XPRisk.
* The p95 of 30 samples is a coarse estimate (the second-largest sample).

## Reproducing

```powershell
python xprisk_performance.py                                   # SQLite only
python xprisk_performance.py --postgres-url postgresql://postgres@127.0.0.1:5432/postgres
python xprisk_performance.py --markdown reports/performance_results.json
```

The PostgreSQL URL is an administrative URL: the harness creates a temporary
`xprisk_perf_<random>` database and drops it afterwards.
