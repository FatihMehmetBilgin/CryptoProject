#!/usr/bin/env bash
set -euo pipefail

# Apply database migrations (idempotent), then start the server.
echo "Running database migrations…"
alembic upgrade head

# NOTE: session tokens are kept in-process, so run a single worker until they are
# moved to JWT/Redis (see THREAT_MODEL.md §7). Override with WEB_CONCURRENCY once
# that is done.
exec uvicorn server.app:app \
    --host 0.0.0.0 \
    --port "${PORT:-8000}" \
    --workers "${WEB_CONCURRENCY:-1}"
