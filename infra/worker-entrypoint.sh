#!/usr/bin/env bash
# Start dockerd, build the sandbox image, pull the model bundle, then run pollers + workers.
set -euo pipefail
dockerd --host=unix:///var/run/docker.sock > /var/log/dockerd.log 2>&1 &
until docker info > /dev/null 2>&1; do sleep 1; done
docker build -q -t pkgsentry-sandbox:latest /app/sandbox
mkdir -p "$WORK_DIR" /app/ml/models/current
python /app/scripts/pull_model.py || echo "no model bundle in storage yet; using heuristic scorer"
python -m pkgsentry_worker.main migrate
python -m pkgsentry_worker.main poll &
exec python -m pkgsentry_worker.main work "${WORKER_CONCURRENCY:-3}"
