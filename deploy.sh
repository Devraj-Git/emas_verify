#!/usr/bin/env bash
# Production deploy: build, migrate, static files, checks.
set -euo pipefail

cd "$(dirname "$0")"

echo "==> Building images"
docker compose build

echo "==> Running deploy checks (must be clean)"
docker compose run --rm app python manage.py check --deploy --fail-level WARNING

echo "==> Applying migrations"
docker compose run --rm app python manage.py migrate --noinput

echo "==> Collecting static files"
docker compose run --rm app python manage.py collectstatic --noinput

echo "==> Starting services"
docker compose up -d

echo "==> Health check"
sleep 3
curl -fsS http://127.0.0.1:8000/api/v1/health/ && echo " - service is up"
