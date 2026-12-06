# Docker assets for XPRisk

| File | Status | Purpose |
|---|---|---|
| `Dockerfile.backend` | **done** | Production image for the FastAPI backend, with Gitleaks 8.30.1, Trivy 0.75.0 and Checkov 3.3.22 (the CI pins, checksum-verified) so `POST /scan/repository` runs real scanners. Built from the repository root; see [`docs/deployment.md`](../docs/deployment.md). |
| `backend-entrypoint.sh` | **done** | Runs the idempotent migrations, then `exec`s uvicorn on `$PORT` (tini is PID 1). |
| `Dockerfile.dashboard` | planned | The dashboard is deployed on Streamlit Community Cloud instead. |

```sh
docker build -f docker/Dockerfile.backend -t xprisk-backend .
docker run --rm -p 8000:10000 -e APP_ENV=development -e DATABASE_URL=sqlite:////tmp/xprisk.db xprisk-backend
docker run --rm --entrypoint sh xprisk-backend -c "gitleaks version && trivy --version && checkov --version"
```

## What is already containerised in the current scope

The **demo application** is containerised in this phase, because Milestone 1
("demo application runs") requires it. That lives in `demo-app/Dockerfile` and
`demo-app/docker-compose.yml`, not here.

## Running a scanner in Docker without a host install

Every scanner adapter also supports Docker execution, which is how the
framework remains usable on a machine where the tools are not installed. The
adapter runs an explicit argument list, never a shell string:

```powershell
docker run --rm `
  -v "${PWD}:/work" `
  zricethezav/gitleaks:latest `
  detect --no-git --source /work --report-format json --report-path /work/reports/gitleaks.json
```

The equivalent images are `aquasec/trivy` for Trivy and
`bridgecrew/checkov` for Checkov. Exact invocations are defined per adapter in
`scanners/`, not constructed from user input.