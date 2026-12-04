"""Performance measurement harness (Phase 20).

Measures how long the unchanged XPRisk code takes, on the machine it runs on.
Nothing in the scoring path is modified, mocked or shortcut: the harness calls
the same functions ``ScanService.evaluate`` calls, and the real FastAPI
application through ``TestClient`` (in-process ASGI, no network socket).

What is measured
----------------
1. **Pipeline stages, in memory** (no database), on the recorded fixture sets:
   parse (the scanners' own parsers), normalize, score (``RiskEngine.assess``),
   coverage, explain (explanation + recommendation).
2. **Scaling with finding count**: parse -> explain on the recorded 651-finding
   Trivy report replicated 1, 2, 4 and 8 times. Each copy gets a distinct
   ``Target``, so every finding keeps a distinct identity. These inputs are
   SYNTHETIC (derived from recorded data) and are labelled as such.
3. **End to end** ``POST /risk/evaluate``: HTTP validation, parsing, scoring,
   explanation, the atomic save and the Phase 17 lifecycle step, repeated in one
   history stream so each assessment after the first is compared with a
   baseline. On SQLite and, when a PostgreSQL URL is given, on PostgreSQL.
4. **Read endpoints** over the history that step 3 stored.

What is NOT measured
--------------------
* Scanner execution time (Trivy, Checkov, Gitleaks, SonarQube). It depends on
  the target, the network and the vulnerability database, not on XPRisk; the
  CI job logs record it per run.
* Concurrency or load. Requests are sequential from one client.
* Network latency: ``TestClient`` calls the application in-process.

Every number is a wall-clock measurement on one machine and is reported with
the machine, the versions and the sample size. They are not portable claims.

Run from the repository root::

    python xprisk_performance.py                         # SQLite, writes the report
    python xprisk_performance.py --postgres-url URL      # also PostgreSQL (admin URL;
                                                         # a temporary database is
                                                         # created and dropped)
    python xprisk_performance.py --quick --output -      # smoke run, print only
    python xprisk_performance.py --markdown reports/performance_results.json
                                                         # the tables in docs/performance.md
"""

from __future__ import annotations

import argparse
import copy
import json
import math
import os
import platform
import statistics
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

REPO = Path(__file__).resolve().parent
DEFAULT_OUTPUT = REPO / "reports" / "performance_results.json"
SCHEMA_VERSION = 1

#: The recorded fixture sets (methodology: the same inputs as the comparative study).
WORKLOADS: dict[str, dict[str, str]] = {
    "insecure": {
        "trivy": "fixtures/trivy/sample_image_scan.json",
        "checkov": "fixtures/checkov/terraform_insecure.json",
        "gitleaks": "fixtures/gitleaks/secrets_detected.json",
        "sonarqube": "fixtures/sonarqube/issues_sample.json",
    },
    "clean": {
        "trivy": "fixtures/trivy/sample_image_scan_clean.json",
        "checkov": "fixtures/checkov/terraform_clean.json",
        "gitleaks": "fixtures/gitleaks/secrets_clean.json",
        "sonarqube": "fixtures/sonarqube/issues_clean.json",
    },
}
SCALE_COPIES = (1, 2, 4, 8)
CONTEXT = {"environment": "production", "exposure": "internet-facing", "change_status": "new"}
READ_ENDPOINTS = (
    "/deployments?limit=50",
    "/deployments/{latest}",
    "/deployments/{latest}/findings?limit=100",
    "/risk/{latest}",
    "/explanation/{latest}",
    "/findings?limit=100",
    "/trends",
    "/analytics/overview",
    "/analytics/findings/lifecycle?limit=50",
    "/analytics/risk-trends",
    "/analytics/scanners",
    "/analytics/assessments/{latest}/comparison",
)


# -- measurement helpers ---------------------------------------------------------------


def summarize(samples_s: list[float]) -> dict[str, float | int]:
    """Milliseconds: n, median, p95 (nearest rank), mean, min, max."""

    ms = sorted(s * 1000.0 for s in samples_s)
    if not ms:
        raise ValueError("no samples")
    rank = max(1, math.ceil(0.95 * len(ms)))
    return {
        "n": len(ms),
        "median_ms": round(statistics.median(ms), 3),
        "p95_ms": round(ms[rank - 1], 3),
        "mean_ms": round(statistics.fmean(ms), 3),
        "min_ms": round(ms[0], 3),
        "max_ms": round(ms[-1], 3),
    }


def measure(fn: Callable[[], Any], repetitions: int, warmup: int) -> tuple[dict[str, float | int], Any]:
    """Run ``fn`` ``warmup`` times unmeasured, then ``repetitions`` times measured."""

    result = None
    for _ in range(warmup):
        result = fn()
    samples = []
    for _ in range(repetitions):
        start = time.perf_counter()
        result = fn()
        samples.append(time.perf_counter() - start)
    return summarize(samples), result


def load_reports(workload: str) -> dict[str, Any]:
    return {name: json.loads((REPO / path).read_text(encoding="utf-8")) for name, path in WORKLOADS[workload].items()}


def replicate_trivy(report: dict[str, Any], copies: int) -> dict[str, Any]:
    """SYNTHETIC: the report's results repeated ``copies`` times, each under a distinct Target."""

    scaled = copy.deepcopy(report)
    results = report.get("Results") or []
    scaled["Results"] = [
        {**copy.deepcopy(result), "Target": f"{result.get('Target', 'target')} [copy {i + 1}]"}
        for i in range(copies) for result in results
    ]
    return scaled


# -- 1 and 2: in-memory pipeline -------------------------------------------------------


def _pipeline():
    """The functions ``ScanService.evaluate`` composes, with the documented defaults."""

    from backend.app.services.scan_service import ScannerReport, build_collection
    from explainability.explanation import build_explanation
    from explainability.recommendation import build_recommendation
    from normalizer.normalizer import normalize_collection
    from risk_engine.coverage import CoveragePolicy, evaluate_coverage
    from risk_engine.engine import RiskEngine

    engine = RiskEngine()
    policy = CoveragePolicy()
    context = engine.context_model.build(**CONTEXT)

    def parse(reports: dict[str, Any]):
        return build_collection(tuple(ScannerReport(n, "FIXTURE", r) for n, r in reports.items()), ())

    def score(findings):
        return engine.assess(findings, context)

    def coverage(collection):
        return evaluate_coverage(collection.statuses, errors={}, policy=policy)

    def explain(assessment, cov):
        return build_explanation(assessment, coverage=cov), build_recommendation(assessment, coverage=cov)

    return parse, normalize_collection, score, coverage, explain


def bench_stages(repetitions: int, warmup: int) -> dict[str, Any]:
    parse, normalize, score, coverage, explain = _pipeline()
    out: dict[str, Any] = {}
    for workload in WORKLOADS:
        reports = load_reports(workload)
        t_parse, collection = measure(lambda: parse(reports), repetitions, warmup)
        t_norm, findings = measure(lambda: normalize(collection), repetitions, warmup)
        t_score, assessment = measure(lambda: score(findings), repetitions, warmup)
        t_cov, cov = measure(lambda: coverage(collection), repetitions, warmup)
        t_expl, _ = measure(lambda: explain(assessment, cov), repetitions, warmup)

        def whole():
            c = parse(reports)
            f = normalize(c)
            a = score(f)
            v = coverage(c)
            explain(a, v)
            return a

        t_total, final = measure(whole, repetitions, warmup)
        out[workload] = {
            "data": "FIXTURE (recorded scanner output)",
            "findings": final.finding_count,
            "findings_by_tool": {k: len(v) for k, v in collection.findings.items()},
            "risk_score": final.risk_score,
            "decision": final.decision.value,
            "stages": {"parse": t_parse, "normalize": t_norm, "score": t_score, "coverage": t_cov,
                       "explain": t_expl},
            "total": t_total,
        }
    return out


def bench_scaling(repetitions: int, warmup: int, copies: tuple[int, ...]) -> list[dict[str, Any]]:
    parse, normalize, score, coverage, explain = _pipeline()
    base = load_reports("insecure")["trivy"]
    rows = []
    for n in copies:
        reports = {"trivy": replicate_trivy(base, n)}

        def whole():
            c = parse(reports)
            a = score(normalize(c))
            explain(a, coverage(c))
            return a

        timing, assessment = measure(whole, repetitions, warmup)
        rows.append({"copies": n, "data": "SYNTHETIC (recorded Trivy report replicated)",
                     "findings": assessment.finding_count, "total": timing,
                     "us_per_finding_median": round(timing["median_ms"] * 1000.0 / assessment.finding_count, 2)})
    return rows


# -- 3 and 4: end to end through the API -----------------------------------------------


def _postgres_database(admin_url: str) -> tuple[Any, str, str]:
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    from backend.app.database.database import normalize_database_url

    admin_url = normalize_database_url(admin_url)
    name = f"xprisk_perf_{uuid.uuid4().hex[:12]}"
    admin = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    return admin, name, make_url(admin_url).set(database=name).render_as_string(hide_password=False)


def _server_version(url: str) -> str:
    from sqlalchemy import create_engine, text

    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            if engine.dialect.name == "sqlite":
                return "SQLite " + conn.execute(text("select sqlite_version()")).scalar_one()
            return "PostgreSQL " + conn.execute(text("show server_version")).scalar_one().split()[0]
    finally:
        engine.dispose()


def _bench_api_on(url: str, assessments: int, read_repetitions: int, warmup: int) -> dict[str, Any]:
    from fastapi.testclient import TestClient

    from backend.app.config import AppSettings
    from backend.app.database.database import make_engine, make_session_factory
    from backend.app.database.migrations import upgrade_database
    from backend.app.main import create_app
    from backend.app.services.scan_service import FixturePolicy, ScanService
    from backend.app.services.storage_service import StorageService
    from risk_engine.coverage import CoveragePolicy
    from risk_engine.engine import RiskEngine
    from scanners.scanner_service import ScannerService

    upgrade_database(url)
    engine = make_engine(url)
    try:
        service = ScanService(storage=StorageService(make_session_factory(engine)), scanner_service=ScannerService(),
                              engine=RiskEngine(), coverage_policy=CoveragePolicy(), fixture_policy=FixturePolicy())
        parts = _time_persistence(service)
        app = create_app(AppSettings(app_name="XPRisk", app_env="test", database_url=url), scan_service=service)
        body = {
            "reports": {n: {"data_origin": "FIXTURE", "report": r} for n, r in load_reports("insecure").items()},
            "context": CONTEXT, "branch": "main", "project": "xprisk/performance",
        }
        with TestClient(app) as client:
            samples, ids, statuses = [], [], []
            for i in range(assessments):
                start = time.perf_counter()
                response = client.post("/risk/evaluate", json={**body, "commit_id": f"perf{i:04d}"})
                samples.append(time.perf_counter() - start)
                if response.status_code != 201:
                    raise RuntimeError(f"/risk/evaluate returned {response.status_code}: {response.text[:300]}")
                ids.append(response.json()["deployment_id"])
            latest = ids[-1]
            comparison = client.get(f"/analytics/assessments/{latest}/comparison").json()
            statuses.append(comparison.get("status"))
            reads = {}
            for template in READ_ENDPOINTS:
                path = template.format(latest=latest)

                def get(path: str = path):
                    r = client.get(path)
                    if r.status_code != 200:
                        raise RuntimeError(f"GET {path} returned {r.status_code}: {r.text[:300]}")
                    return len(r.content)

                timing, size = measure(get, read_repetitions, warmup)
                reads[template] = {**timing, "response_bytes": size}
        first, rest = samples[0], samples[1:]
        return {
            "server": _server_version(url),
            "evaluate": {
                "assessments": assessments,
                "findings_per_assessment": 0 if not ids else _finding_count(app_url=url, deployment_id=latest),
                "first_assessment_ms": round(first * 1000.0, 3),
                "with_baseline": summarize(rest) if rest else None,
                "save_assessment": summarize(parts["save_assessment"]),
                "lifecycle_step": summarize(parts["lifecycle_step"]),
                "latest_comparison_status": statuses[0],
            },
            "reads_after_history": reads,
        }
    finally:
        engine.dispose()


def _time_persistence(service: Any) -> dict[str, list[float]]:
    """Time the atomic save and the Phase 17 lifecycle step of every assessment.

    The two calls are wrapped on this service instance only; arguments, results
    and exceptions pass through unchanged.
    """

    parts: dict[str, list[float]] = {"save_assessment": [], "lifecycle_step": []}

    def timed(name: str, fn: Callable[..., Any]) -> Callable[..., Any]:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            start = time.perf_counter()
            try:
                return fn(*args, **kwargs)
            finally:
                parts[name].append(time.perf_counter() - start)
        return wrapper

    service.storage.save_assessment = timed("save_assessment", service.storage.save_assessment)
    service._record_history = timed("lifecycle_step", service._record_history)
    return parts


def _finding_count(*, app_url: str, deployment_id: int) -> int:
    from sqlalchemy import create_engine, func, select

    from backend.app.models import Finding

    engine = create_engine(app_url)
    try:
        with engine.connect() as conn:
            return conn.execute(select(func.count()).select_from(Finding)
                                .where(Finding.deployment_id == deployment_id)).scalar_one()
    finally:
        engine.dispose()


def bench_api(postgres_url: str | None, assessments: int, read_repetitions: int, warmup: int) -> dict[str, Any]:
    out: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="xprisk-perf-") as tmp:
        out["sqlite"] = _bench_api_on(f"sqlite:///{Path(tmp, 'perf.db').as_posix()}", assessments,
                                      read_repetitions, warmup)
    if postgres_url:
        from sqlalchemy import text

        admin, name, url = _postgres_database(postgres_url)
        try:
            out["postgresql"] = _bench_api_on(url, assessments, read_repetitions, warmup)
        finally:
            with admin.connect() as conn:
                conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
            admin.dispose()
    return out


# -- report ----------------------------------------------------------------------------


def environment() -> dict[str, Any]:
    import fastapi
    import pydantic
    import sqlalchemy

    return {
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor() or "unknown",
        "logical_cpus": os.cpu_count(),
        "packages": {"fastapi": fastapi.__version__, "pydantic": pydantic.__version__,
                     "sqlalchemy": sqlalchemy.__version__},
    }


def run(*, repetitions: int, warmup: int, assessments: int, read_repetitions: int,
        copies: tuple[int, ...], postgres_url: str | None) -> dict[str, Any]:
    started = datetime.now(timezone.utc)
    report = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": started.isoformat(timespec="seconds"),
        "environment": environment(),
        "parameters": {"repetitions": repetitions, "warmup": warmup, "assessments": assessments,
                       "read_repetitions": read_repetitions, "scale_copies": list(copies), "context": CONTEXT},
        "not_measured": ["scanner execution time", "concurrent load", "network latency (in-process ASGI)"],
        "stages": bench_stages(repetitions, warmup),
        "scaling": bench_scaling(repetitions, warmup, copies),
        "api": bench_api(postgres_url, assessments, read_repetitions, warmup),
    }
    report["duration_s"] = round((datetime.now(timezone.utc) - started).total_seconds(), 1)
    return report


def markdown_tables(report: dict[str, Any]) -> str:
    """The result tables of docs/performance.md, generated from a report (no hand-copied numbers)."""

    def ms(x: dict[str, Any]) -> str:
        return f"{x['median_ms']:.1f} | {x['p95_ms']:.1f}"

    env, par = report["environment"], report["parameters"]
    lines = [
        f"Measured {report['generated_at']} on {env['platform']}, {env['processor']}, {env['logical_cpus']} logical "
        f"CPUs, CPython {env['python']} (FastAPI {env['packages']['fastapi']}, SQLAlchemy "
        f"{env['packages']['sqlalchemy']}). In-memory cases: {par['repetitions']} measured runs after "
        f"{par['warmup']} warm-up runs. Times in milliseconds, median | p95.",
        "",
        "**1. Pipeline stages, in memory (FIXTURE data; stage columns are medians)**",
        "",
        "| Workload | Findings | Parse | Normalize | Score | Coverage | Explain | Total median | Total p95 |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for name, w in report["stages"].items():
        st = w["stages"]
        lines.append(f"| {name} | {w['findings']} | " + " | ".join(f"{st[k]['median_ms']:.2f}" for k in
                     ("parse", "normalize", "score", "coverage", "explain")) + f" | {ms(w['total'])} |")
    lines += ["", "**2. Scaling, parse to explain (SYNTHETIC: the recorded Trivy report replicated)**", "",
              "| Copies | Findings | Median | p95 | Median per finding (us) |", "|---|---|---|---|---|"]
    for r in report["scaling"]:
        lines.append(f"| {r['copies']} | {r['findings']} | {ms(r['total'])} | {r['us_per_finding_median']:.1f} |")
    dbs = list(report["api"])
    lines += ["", f"**3. End to end `POST /risk/evaluate` ({par['assessments']} sequential assessments of "
              f"{report['api'][dbs[0]]['evaluate']['findings_per_assessment']} findings in one history stream)**", "",
              "| Measure | " + " | ".join(report["api"][d]["server"] + " median | p95" for d in dbs) + " |",
              "|---|" + "---|---|" * len(dbs)]
    first = " | ".join(f"{report['api'][d]['evaluate']['first_assessment_ms']:.1f} | -" for d in dbs)
    lines.append(f"| first assessment (no baseline) | {first} |")
    for key, label in (("with_baseline", "request, with a baseline"), ("save_assessment", "of which: atomic save"),
                       ("lifecycle_step", "of which: lifecycle step")):
        lines.append(f"| {label} | " + " | ".join(ms(report["api"][d]["evaluate"][key]) for d in dbs) + " |")
    lines += ["", f"**4. Read endpoints after that history ({par['read_repetitions']} requests each)**", "",
              "| Endpoint | " + " | ".join(report["api"][d]["server"] + " median | p95" for d in dbs) + " | Response |",
              "|---|" + "---|---|" * len(dbs) + "---|"]
    for path in report["api"][dbs[0]]["reads_after_history"]:
        cells = " | ".join(ms(report["api"][d]["reads_after_history"][path]) for d in dbs)
        size = report["api"][dbs[0]]["reads_after_history"][path]["response_bytes"]
        lines.append(f"| `GET {path}` | {cells} | {size:,} B |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repetitions", type=int, default=30, help="measured runs per in-memory case")
    parser.add_argument("--warmup", type=int, default=3, help="unmeasured runs before each case")
    parser.add_argument("--assessments", type=int, default=30, help="sequential POST /risk/evaluate per database")
    parser.add_argument("--read-repetitions", type=int, default=30, help="measured requests per read endpoint")
    parser.add_argument("--postgres-url", default=os.environ.get("XPRISK_PERF_POSTGRES_URL"),
                        help="PostgreSQL admin URL; a temporary database is created and dropped")
    parser.add_argument("--quick", action="store_true", help="smoke run: 2 repetitions, 3 assessments, copies 1,2")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT), help="report path, or '-' to print only")
    parser.add_argument("--markdown", metavar="REPORT", help="print the docs tables of an existing report and exit")
    args = parser.parse_args(argv)

    if args.markdown:
        sys.stdout.write(markdown_tables(json.loads(Path(args.markdown).read_text(encoding="utf-8"))))
        return 0

    if args.quick:
        args.repetitions, args.warmup, args.assessments, args.read_repetitions = 2, 1, 3, 2
    for name in ("repetitions", "assessments", "read_repetitions"):
        if getattr(args, name) < 1:
            parser.error(f"--{name.replace('_', '-')} must be at least 1")
    copies = (1, 2) if args.quick else SCALE_COPIES

    report = run(repetitions=args.repetitions, warmup=max(0, args.warmup), assessments=args.assessments,
                 read_repetitions=args.read_repetitions, copies=copies, postgres_url=args.postgres_url)
    text = json.dumps(report, indent=2, sort_keys=False) + "\n"
    if args.output == "-":
        sys.stdout.write(text)
    else:
        Path(args.output).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {args.output} in {report['duration_s']} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
