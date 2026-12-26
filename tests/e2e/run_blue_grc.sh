#!/bin/sh
# Blue <-> GRC integration test on a private, internal Docker network with throwaway
# containers. Creates and removes only its own e2e-* objects. Needs the built images
# secplat/grc:1.0.0 and secplat-blue; source is mounted read-only from the working tree.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && { pwd -W 2>/dev/null || pwd; })
ID=e2e-$$
export MSYS_NO_PATHCONV=1
tok() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
RED=$(tok); BLUE=$(tok); ADMIN=$(tok); PW=$(tok)
cleanup() { docker rm -f "$ID-grc" >/dev/null 2>&1 || true; docker network rm "$ID" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker network create --internal "$ID" >/dev/null
docker run -d --name "$ID-grc" --network "$ID" -v "$ROOT:/work:ro" -w /tmp --entrypoint sh \
  -e MODE=integrated -e RED_SERVICE_TOKEN="$RED" -e BLUE_SERVICE_TOKEN="$BLUE" -e ADMIN_SERVICE_TOKEN="$ADMIN" \
  -e GRC_BOOTSTRAP_ADMIN_PASSWORD="$PW" -e GRC_DATABASE_URL=sqlite:////tmp/grc.db -e GRC_UPLOADS_DIR=/tmp/uploads \
  -e GRC_EMBEDDER=hashing -e GRC_VECTOR_STORE=memory -e GRC_LLM_BACKEND=disabled -e FIXTURES_DIR=/work/shared/fixtures \
  -e PYTHONPATH=/work/grc:/work/shared/contracts/models secplat/grc:1.0.0 \
  -c 'exec uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8000' >/dev/null
docker run --rm --name "$ID-blue" --network "$ID" -v "$ROOT:/work:ro" -w /tmp --entrypoint python \
  -e GRC_BASE_URL="http://$ID-grc:8000" -e BLUE_SERVICE_TOKEN="$BLUE" -e RED_SERVICE_TOKEN="$RED" \
  -e ADMIN_SERVICE_TOKEN="$ADMIN" -e E2E_ADMIN_PASSWORD="$PW" -e PYTHONPATH=/work/blue/src \
  -e PYTHONDONTWRITEBYTECODE=1 secplat-blue:latest /work/tests/e2e/blue_grc_e2e.py || {
    echo "--- GRC log ---"; docker logs --tail 30 "$ID-grc" 2>&1; exit 1; }
