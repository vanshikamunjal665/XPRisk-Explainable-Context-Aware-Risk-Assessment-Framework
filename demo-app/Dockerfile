# ===========================================================================
# XPRisk demo application
#
# This image is the scan target for Trivy. Build it, then let XPRisk assess it:
#
#   docker build -t xprisk-demo-app:latest .
#   docker run --rm -p 5000:5000 xprisk-demo-app:latest
#   curl.exe http://127.0.0.1:5000/health
#
# Security posture of this Dockerfile
# ----------------------------------
# A hardened, minimal image, so that Trivy reports only what is really
# deployed:
#
#   * Both stages use Chainguard's Python images, pinned by digest. The runtime
#     image holds the Python interpreter, its shared libraries and the CA
#     certificate bundle, and nothing else: no shell, no package manager, no
#     pip and no setuptools.
#   * The builder (the -dev variant, which has pip) installs the pinned
#     requirements into a virtual environment created WITHOUT pip, so the
#     only packages copied into the runtime are the application's own
#     dependencies.
#   * The application runs as Chainguard's unprivileged `nonroot` user
#     (uid/gid 65532). Its code is owned by root and is read-only to it.
#
# Chainguard publishes only the `latest` tags without a subscription, which
# currently carry Python 3.15. The digests below fix the exact images; update
# both together (same Python minor version) and rebuild/rescan when bumping.
#
# Phase 3's deliberately weakened variant is
# scenarios/insecure/Dockerfile.vulnerable, a separate controlled test case.
# ===========================================================================

# --- Stage 1: dependency installation --------------------------------------
# cgr.dev/chainguard/python:latest-dev (Python 3.15.2), pulled 2026-12-04
FROM cgr.dev/chainguard/python@sha256:60aaea7ad0d9aaf267599cc22b2b0bcca84daa39f3c61e451ec38d42e2148afc AS builder

ENV PIP_NO_CACHE_DIR=1     PIP_DISABLE_PIP_VERSION_CHECK=1

USER root
WORKDIR /build

COPY app/requirements.txt ./requirements.txt

# The venv gets no pip of its own; the builder's pip installs into it.
RUN python -m venv --without-pip /opt/venv     && python -m pip --python /opt/venv/bin/python install --no-compile -r requirements.txt

# --- Stage 2: runtime ------------------------------------------------------
# cgr.dev/chainguard/python:latest (Python 3.15.2), pulled 2026-12-04
FROM cgr.dev/chainguard/python@sha256:c6da66393406dfa90888084fa65710e7dec476370d108b1a40a7c4ee4bac7a51 AS runtime

LABEL org.opencontainers.image.title="XPRisk Demo Application"       org.opencontainers.image.description="Scan target for the XPRisk framework"       org.opencontainers.image.version="0.1.0"

ENV PYTHONDONTWRITEBYTECODE=1     PYTHONUNBUFFERED=1     PATH="/opt/venv/bin:/usr/bin:/bin"     DEMO_HOST=0.0.0.0     DEMO_PORT=5000     DEMO_SCENARIO=clean     DEMO_ENVIRONMENT=development

COPY --from=builder /opt/venv /opt/venv

WORKDIR /app
COPY app/ ./app/

# Chainguard's built-in unprivileged user (the base image has no useradd).
USER 65532:65532

EXPOSE 5000

# Uses the interpreter already present in the image (there is no shell, curl
# or wget). Exec form, so no shell is needed.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3     CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=4).status == 200 else 1)"]

# The base image's ENTRYPOINT is /usr/bin/python; replace it so the command
# below runs as written.
ENTRYPOINT []
CMD ["python", "-m", "app.main"]
