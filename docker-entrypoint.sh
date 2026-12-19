#!/bin/sh
# Apply schema migrations (idempotent on databases created by the older create_all path), then serve.
set -e
cd /app/backend
alembic upgrade head
exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" --workers "${UVICORN_WORKERS:-1}"
