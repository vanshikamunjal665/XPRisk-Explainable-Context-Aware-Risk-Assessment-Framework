"""The backend Docker image (``docker/Dockerfile.backend``).

Two layers:

* **Static checks (always run).** The Dockerfile pins the same scanner versions
  and checksums as CI, runs as a non-root user under tini, verifies every scanner
  at build time and declares a health check; ``.dockerignore`` keeps local
  environments, databases and ``.env`` files out of the build context.
* **Live checks (need Docker).** Set ``XPRISK_TEST_DOCKER_IMAGE`` to a built image
  (``docker build -f docker/Dockerfile.backend -t xprisk-backend .``) to verify
  that all three scanners execute inside it and that the API starts and answers
  ``/health``. Without it they are skipped with that reason, never passed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
import uuid
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
DOCKERFILE = REPO / "docker" / "Dockerfile.backend"
ENTRYPOINT = REPO / "docker" / "backend-entrypoint.sh"
WORKFLOW = REPO / ".github" / "workflows" / "xprisk.yml"
IMAGE = os.environ.get("XPRISK_TEST_DOCKER_IMAGE", "").strip()


def _arg(name: str) -> str:
    match = re.search(rf"^ARG {name}=(\S+)$", DOCKERFILE.read_text(encoding="utf-8"), flags=re.M)
    assert match, f"Dockerfile has no ARG {name}"
    return match.group(1)


def _ci(name: str) -> str:
    match = re.search(rf'^\s+{name}: "([^"]+)"$', WORKFLOW.read_text(encoding="utf-8"), flags=re.M)
    assert match, f"workflow has no {name}"
    return match.group(1)


# -- static -------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize("name", ["GITLEAKS_VERSION", "GITLEAKS_SHA256", "TRIVY_VERSION", "TRIVY_SHA256",
                                  "CHECKOV_VERSION"])
def test_scanner_pins_match_ci(name):
    """Production runs the scanner builds CI and the recorded fixtures use."""

    assert _arg(name) == _ci(name)


@pytest.mark.unit
def test_dockerfile_hardening():
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert re.search(r"^FROM python:3\.12\.\d+-slim-bookworm$", text, flags=re.M), "pinned Python 3.12 base"
    assert text.count("sha256sum --check --strict") == 2, "both downloaded binaries are checksum-verified"
    assert re.search(r"^USER xprisk$", text, flags=re.M), "runs as the unprivileged user"
    assert 'ENTRYPOINT ["/usr/bin/tini", "--"' in text, "tini is PID 1 so SIGTERM reaches uvicorn"
    assert "HEALTHCHECK" in text and "/health" in text
    assert "RUN gitleaks version && trivy --version && checkov --version" in text, "build fails if a scanner cannot run"
    assert "python -m venv /opt/checkov" in text, "checkov is isolated from the API's dependencies"
    for forbidden in ("ARG XPRISK_API_TOKEN", "ENV XPRISK_API_TOKEN", "ENV DATABASE_URL", "ENV GITHUB_ACTIONS_TOKEN",
                      "COPY .env", "COPY . "):
        assert forbidden not in text, f"image must not embed: {forbidden}"


@pytest.mark.unit
def test_entrypoint_execs_uvicorn_on_the_render_port():
    text = ENTRYPOINT.read_text(encoding="utf-8")
    assert text.startswith("#!/bin/sh\n") and "\r" not in text
    assert "set -eu" in text
    assert "python -m backend.app.database.init_db" in text
    assert re.search(r'^exec python -m uvicorn backend\.app\.main:app', text, flags=re.M)
    assert '--port "${PORT:-10000}"' in text


@pytest.mark.unit
def test_dockerignore_is_an_allow_list_that_excludes_local_state():
    lines = [ln.strip() for ln in (REPO / ".dockerignore").read_text(encoding="utf-8").splitlines()
             if ln.strip() and not ln.startswith("#")]
    assert lines[0] == "*", "everything is excluded unless allowed"
    allowed = {ln[1:].rstrip("/") for ln in lines if ln.startswith("!")}
    assert allowed == {"__init__.py", "backend", "scanners", "normalizer", "risk_engine", "explainability",
                       "fixtures", "docker/backend-entrypoint.sh"}
    for pattern in ("**/.env", "**/*.db", "**/__pycache__"):
        assert pattern in lines
    copied = set(re.findall(r"^COPY (?:--\S+ )*(\S+) ", DOCKERFILE.read_text(encoding="utf-8"), flags=re.M))
    assert copied - {"backend/requirements.txt"} <= allowed


@pytest.mark.unit
def test_every_package_the_api_imports_is_copied_into_the_image():
    text = DOCKERFILE.read_text(encoding="utf-8")
    for package in ("backend", "scanners", "normalizer", "risk_engine", "explainability", "fixtures"):
        assert re.search(rf"^COPY {package} /app/{package}$", text, flags=re.M), package


# -- live (Docker) -------------------------------------------------------------------

needs_image = pytest.mark.skipif(
    not IMAGE or shutil.which("docker") is None,
    reason="set XPRISK_TEST_DOCKER_IMAGE to a built docker/Dockerfile.backend image (and have Docker running)",
)


@pytest.mark.integration
@pytest.mark.slow
@needs_image
def test_all_three_scanners_execute_inside_the_image():
    out = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "sh", IMAGE, "-c",
         "id -u; gitleaks version; trivy --version; checkov --version"],
        capture_output=True, text=True, timeout=300, check=True,
    ).stdout
    lines = out.splitlines()
    assert lines[0] != "0", "the image must not run as root"
    assert _arg("GITLEAKS_VERSION") in out
    assert f"Version: {_arg('TRIVY_VERSION')}" in out
    assert _arg("CHECKOV_VERSION") in out


@pytest.mark.integration
@pytest.mark.slow
@needs_image
def test_the_backend_starts_and_answers_health():
    name = f"xprisk-test-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        ["docker", "run", "-d", "--name", name, "-p", "127.0.0.1::10000",
         "-e", "APP_ENV=production", "-e", "XPRISK_API_TOKEN=docker-test-token-1",
         "-e", "DATABASE_URL=sqlite:////tmp/xprisk.db", IMAGE],
        capture_output=True, text=True, timeout=120, check=True,
    )
    try:
        port = subprocess.run(["docker", "port", name, "10000/tcp"], capture_output=True, text=True,
                              timeout=30, check=True).stdout.strip().splitlines()[0].rsplit(":", 1)[1]
        body = None
        for _ in range(60):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as response:
                    body = json.loads(response.read())
                    break
            except OSError:
                time.sleep(1)
        assert body == {"status": "healthy", "app": "XPRisk", "environment": "production", "database": "ok"}
        # Every other route is protected in production.
        req = urllib.request.Request(f"http://127.0.0.1:{port}/scan/repository", data=b"{}", method="POST",
                                     headers={"Content-Type": "application/json"})
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=10)
        assert exc.value.code == 401
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)
