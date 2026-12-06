#!/bin/sh
# XPRisk backend container entrypoint (docker/Dockerfile.backend).
#
# 1. Upgrades the database schema (idempotent Alembic migrations), unless
#    XPRISK_MIGRATE_ON_START=0. A failed migration stops the container, so a
#    new deploy never serves traffic against a schema it does not understand.
# 2. Replaces itself with uvicorn (exec), which tini forwards SIGTERM to, so
#    Render's shutdown drains requests instead of killing the process.
#
# PORT is set by Render; 10000 is Render's default.
set -eu

if [ "${XPRISK_MIGRATE_ON_START:-1}" != "0" ]; then
    python -m backend.app.database.init_db
fi

exec python -m uvicorn backend.app.main:app \
    --host 0.0.0.0 \
    --port "${PORT:-10000}" \
    --workers 1 \
    --timeout-graceful-shutdown 30
