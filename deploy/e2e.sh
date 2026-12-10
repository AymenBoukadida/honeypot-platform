#!/usr/bin/env bash
set -euo pipefail

if ! docker compose version >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "e2e: docker unavailable"
  exit 77
fi

E2E_ENV="$(mktemp)"
E2E_HOSTS="$(mktemp)"
cleanup() {
  rm -f "$E2E_ENV" "$E2E_HOSTS"
}
trap cleanup EXIT

cat > "$E2E_ENV" <<'EOF'
HP_DATA_DIR=/data
HP_ADMIN_PASSWORD_HASH=e2e-admin-hash
HP_SESSION_SECRET=e2e-session-secret
HP_NEST_WEBHOOK_SECRET=e2e-nest-secret
HP_DECOY_HOSTNAME=decoy.e2e.local
HP_HOOKS_HOSTNAME=hooks.e2e.local
HP_SITE_SCHEME=http
PUBLIC_IP=127.0.0.1
HP_RETENTION_DAYS=30
HP_DATABASE_BUDGET_BYTES=8589934592
HP_ARTIFACT_QUOTA_BYTES=1073741824
HP_ADMIN_SECURE_COOKIE=0
EOF

cat > "$E2E_HOSTS" <<'EOF'
127.0.0.1 hooks.e2e.local
127.0.0.1 decoy.e2e.local
EOF
if ! grep -q "hooks.e2e.local" /etc/hosts; then
  cat "$E2E_HOSTS" >> /etc/hosts 2>/dev/null || sudo tee -a /etc/hosts < "$E2E_HOSTS" >/dev/null
fi

docker compose --env-file "$E2E_ENV" -p honeypot-e2e up -d --build

attempts=0
until docker compose -p honeypot-e2e exec -T app python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=3).status==200 else 1)"; do
  attempts=$((attempts + 1))
  if [ "$attempts" -ge 60 ]; then
    echo "e2e: health check timed out" >&2
    exit 1
  fi
  sleep 2
done
docker compose -p honeypot-e2e exec -T app python -c "import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=5).status==200"

docker compose -p honeypot-e2e exec -T app python -c '
import secrets
import httpx
from honeypot.db import build_engine
from honeypot.models import Deployment, ServiceInstance
from honeypot.security import hash_service_token
from honeypot.settings import Settings
from sqlalchemy import select
from sqlalchemy.orm import Session

engine = build_engine(Settings.from_env())
with Session(engine) as session:
    deployment = session.scalar(select(Deployment).where(Deployment.name == "default"))
    if deployment is None:
        deployment = Deployment(name="default")
        session.add(deployment)
        session.flush()
    token = "e2e_" + secrets.token_hex(16)
    instance = ServiceInstance(
        deployment_id=deployment.id,
        name="e2e-decoy",
        service_type="http-decoy",
        hostname="decoy.e2e.local",
        pack_id="http-decoy",
        port=8080,
        token_hash=hash_service_token(token),
        is_enabled=True,
    )
    session.add(instance)
    session.flush()
    session.commit()

envelope = {
    "ingestion_id": "e2e-ingestion-1",
    "event_type": "http_request",
    "occurred_at": "2026-12-08T00:00:00Z",
    "source_ip": "203.0.113.77",
    "destination_port": 8080,
}
response = httpx.post(
    "http://127.0.0.1:8000/internal/v1/events",
    json=envelope,
    headers={"Authorization": "Bearer " + token},
)
raise SystemExit(0 if response.status_code in (200, 201) else 1)
'

docker compose -p honeypot-e2e exec -T app python -c "
import os
import httpx
response = httpx.post(
    'http://127.0.0.1:8000/hooks/nest/' + os.environ['HP_NEST_WEBHOOK_SECRET'],
    json={'token': 'e2e-token', 'memo': 'hp_e2e', 'time': '2026-12-08T00:00:00Z', 'channel': 'token_exposed'},
    headers={'content-type': 'application/json'},
)
raise SystemExit(0 if response.status_code == 204 else 1)
"

found=0
for _ in $(seq 1 30); do
  if docker compose -p honeypot-e2e exec -T app python -c "
from honeypot.db import build_engine
from honeypot.settings import Settings
from honeypot.models import CanaryHit
from sqlalchemy import select
from sqlalchemy.orm import Session

engine = build_engine(Settings.from_env())
with Session(engine) as session:
    found = session.scalar(select(CanaryHit)) is not None
raise SystemExit(0 if found else 1)
"; then
    found=1
    break
  fi
  sleep 2
done
if [ "$found" -ne 1 ]; then
  echo "e2e: canary hit not visible" >&2
  exit 1
fi

decoy_ok=0
for _ in $(seq 1 30); do
  if python3 -c "
import urllib.request
with urllib.request.urlopen('http://decoy.e2e.local:80/', timeout=10) as response:
    raise SystemExit(0 if response.status == 200 else 1)
"; then
    decoy_ok=1
    break
  fi
  sleep 2
done
if [ "$decoy_ok" -ne 1 ]; then
  echo "e2e: decoy not reachable through caddy" >&2
  exit 1
fi
echo "e2e: decoy reachable through caddy"

if python3 -c "
import urllib.request
import urllib.error

try:
    urllib.request.urlopen('http://hooks.e2e.local:80/admin/timeline')
    raise SystemExit(1)
except urllib.error.HTTPError as error:
    raise SystemExit(0 if error.code == 404 else 1)
"; then
  echo "e2e: /admin blocked through caddy"
else
  echo "e2e: /admin reachable through caddy" >&2
  exit 1
fi

if docker compose -p honeypot-e2e logs caddy 2>/dev/null | grep -q "hooks/nest"; then
  echo "e2e: hook path found in caddy logs" >&2
  exit 1
fi

INSPECTION="$(docker inspect $(docker compose -p honeypot-e2e ps -q) --format '{{.Name}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{range .Mounts}}{{.Type}}:{{.Source}}:{{.Destination}}:{{.Mode}} {{end}}')"
if printf '%s' "$INSPECTION" | grep -Eq 'privileged.*true|:host|docker\.sock'; then
  echo "e2e: unsafe container configuration detected" >&2
  exit 1
fi

docker compose -p honeypot-e2e down -v

echo "e2e: ok"
