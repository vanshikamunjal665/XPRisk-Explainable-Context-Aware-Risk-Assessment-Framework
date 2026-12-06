# Deploying XPRisk: backend on Render (Docker), dashboard on Streamlit Community Cloud

The backend has to *run the scanners* for `POST /scan/repository`, so the
service needs Gitleaks, Trivy and Checkov installed, not only Python. The
Render native Python runtime has none of them. Repository scanning therefore
needs the Docker image in [`docker/Dockerfile.backend`](../docker/Dockerfile.backend).
Manual report upload (`POST /risk/evaluate`) runs no scanner and works on either
runtime.

## Why the first production scans were wrong

The dashboard used `http://127.0.0.1:8000` whenever `XPRISK_API_URL` was not
configured. Repository scans that looked like production scans actually ran
on a developer's Windows workstation. There, Windows Application Control
blocks Trivy (`WinError 4551`) and Checkov is not on the backend's `PATH`.
Those results were stored in the local `xprisk_dev.db`, not in the deployed
database.

Two changes fix this:

1. **The dashboard no longer falls back to localhost in production**
   (`dashboard/api_client.py`). On Streamlit Community Cloud, or with
   `XPRISK_DASHBOARD_ENV=production`, a missing `XPRISK_API_URL` is a visible
   configuration error, and so is an `http://` or local URL. Local development
   still falls back to `http://127.0.0.1:8000`.
2. **The backend image ships the scanners.** It uses the same pinned,
   checksum-verified versions as CI: Gitleaks 8.30.1, Trivy 0.75.0 and Checkov
   3.3.22.

## Backend on Render

### Before switching runtime

Moving an existing Render service from the native Python runtime to Docker
changes how it is built and started. Note the current settings first (Build
Command, Start Command, Pre-Deploy Command, environment variables, health
check path and instance type) so you can switch back.

The lowest-risk path is a **new** Docker web service next to the current one:

1. Create the new service from the same repository and branch, with runtime
   **Docker**.
2. Copy every environment variable across. Point it at the **same**
   `DATABASE_URL`.
3. Verify the new service as described below.
4. Point the dashboard at its URL.
5. Delete the old service only once everything works.

Manual uploads keep working on the old URL throughout.

### Settings

| Setting | Value |
|---|---|
| Runtime | Docker |
| Dockerfile Path | `docker/Dockerfile.backend` |
| Docker Build Context Directory | `.` (repository root; the image copies `backend/`, `scanners/`, `fixtures/` and other root folders) |
| Docker Command | leave empty (the image's entrypoint runs migrations, then uvicorn on `$PORT`) |
| Pre-Deploy Command | leave empty, or `python -m backend.app.database.init_db` with `XPRISK_MIGRATE_ON_START=0` |
| Health Check Path | `/health` |
| Instance type | **Standard (2 GB RAM)** or larger. Checkov and Trivy's vulnerability database together need more than the 512 MB of Free and Starter. |
| Disk | none needed. Scans use `/tmp` and are deleted afterwards; Trivy's database cache (~1 GB once extracted) lives in the image and is refreshed into the container's ephemeral filesystem. |

### Environment variables

| Variable | Required | Value |
|---|---|---|
| `APP_ENV` | yes | `production` (fixture replay is refused, and a token is required) |
| `DATABASE_URL` | yes | the existing database URL. The image's default SQLite path is not writable and not persistent. |
| `XPRISK_API_TOKEN` or `XPRISK_API_TOKENS_FILE` | yes | the API token (see `docs/api.md`, Security). The dashboard needs a token with `read` and `write` scopes. |
| `CORS_ORIGINS` | no | not needed for the dashboard (it calls the API server-side) |
| `GITHUB_ACTIONS_TOKEN` | no | also raises the GitHub API rate limit for repository scans (60/hour/IP without it) |
| `XPRISK_REPO_SCAN_MAX_REPO_MB` | no | default `100` |
| `XPRISK_REPO_SCAN_MAX_FILES` | no | default `20000` |
| `XPRISK_REPO_SCAN_SCANNER_TIMEOUT` | no | seconds per scanner, default `300` |
| `XPRISK_REPO_SCAN_DOWNLOAD_TIMEOUT` | no | default `120` |
| `XPRISK_REPO_SCAN_MAX_CONCURRENT` | no | default `1`. Raise it only with more memory. |
| `XPRISK_MIGRATE_ON_START` | no | default `1`. Set `0` when migrations run as a Pre-Deploy Command. |

`PORT` is set by Render. Never put secrets in the Dockerfile or the repository;
the image contains none.

### Verify the deployed backend (production, not local)

1. **Health:** `curl https://<your-service>.onrender.com/health` should return
   `{"status":"healthy", ..., "database":"ok"}`.
2. **Scanner binaries:** open the service's **Shell** tab on Render and run:
   ```sh
   gitleaks version     # 8.30.1
   trivy --version      # Version: 0.75.0, plus the vulnerability DB dates
   checkov --version    # 3.3.22
   ```
   The image build already runs these three commands and fails if any of them
   fails. The build log on Render shows their output.
3. **A repository scan:** run one from the dashboard (below). In the result,
   `statuses` must show each of `gitleaks`, `trivy` and `checkov` as `SUCCESS`
   or `NO_FINDINGS`, `coverage.level` must be `FULL`, and no error may mention
   `WinError`. A Windows error means the dashboard is still talking to a
   Windows machine.

## Dashboard on Streamlit Community Cloud

Open the app's **Settings → Secrets** and add (top-level keys):

```toml
XPRISK_API_URL = "https://<your-service>.onrender.com"   # insert your Render URL here
XPRISK_API_TOKEN = "<token with read and write scopes>"
XPRISK_DASHBOARD_ENV = "production"
# optional
XPRISK_API_TIMEOUT = "30"
XPRISK_REPO_SCAN_TIMEOUT = "1200"
```

Main file: `dashboard/app.py`. Dependencies: `dashboard/requirements.txt` (no
new ones). The dashboard reads these keys from the environment first, then from
Streamlit secrets.

**Confirm it is not using localhost:** the sidebar shows `API connected ·
production` and the backend URL underneath. That URL must be your Render URL.
If the secret is missing, the page shows
`Dashboard misconfigured: XPRISK_API_URL is not set ...` instead of contacting
anything.

## Local development (unchanged)

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --port 8000
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

With no `XPRISK_API_URL` and no production setting, the dashboard uses
`http://127.0.0.1:8000`. On Windows, repository scans then run with whatever
scanners that machine has (see
[`real-scanner-verification.md`](real-scanner-verification.md)). To use the real
scanners locally, run the image:

```powershell
docker build -f docker/Dockerfile.backend -t xprisk-backend .
docker run --rm -p 8000:10000 -e APP_ENV=development -e DATABASE_URL=sqlite:////tmp/xprisk.db xprisk-backend
```

## Limitations

- One uvicorn worker, and one repository scan at a time by default. A second
  concurrent scan gets a `429`.
- A scan is a single synchronous request, typically 30 s to a few minutes.
  The dashboard waits up to `XPRISK_REPO_SCAN_TIMEOUT` seconds.
- Behind Render's proxy, the API sees the proxy's address as the client, so
  the failed-authentication limiter counts all clients together. This is
  unchanged from the native runtime.
- Trivy's vulnerability database is baked in at build time and refreshed by
  Trivy when it is older than a day. That needs outbound access to `ghcr.io`.
