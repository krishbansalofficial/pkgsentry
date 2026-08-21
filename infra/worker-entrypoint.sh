#!/usr/bin/env bash
# Start dockerd, build the sandbox image, pull the model bundle, then run pollers + workers.
set -euo pipefail
dockerd --host=unix:///var/run/docker.sock > /var/log/dockerd.log 2>&1 &
until docker info > /dev/null 2>&1; do sleep 1; done
docker build -q -t pkgsentry-sandbox:latest /app/sandbox
mkdir -p "$WORK_DIR" /app/ml/models/current
if ! python /app/scripts/pull_model.py; then
  # fail closed in production: only run the heuristic scorer when explicitly allowed
  if [ "${ENV:-dev}" != "dev" ] && [ "${ALLOW_HEURISTIC:-0}" != "1" ]; then
    echo "FATAL: no verified model bundle (set ALLOW_HEURISTIC=1 to run heuristic-only)" >&2
    exit 1
  fi
  echo "WARNING: running with heuristic scorer (no verified model bundle)" >&2
fi
python -m pkgsentry_worker.main migrate
python -m pkgsentry_worker.main poll &
exec python -m pkgsentry_worker.main work "${WORKER_CONCURRENCY:-3}"
