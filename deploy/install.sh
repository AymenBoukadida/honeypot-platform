#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_DIR"

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --non-interactive) ;;
    *)
      echo "install: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

if [ "$(uname -s)" != "Linux" ]; then
  echo "install: Linux is required" >&2
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "install: docker compose v2 is required" >&2
  exit 1
fi

if ! command -v uv >/dev/null 2>&1; then
  echo "install: uv is required to run preflight and generate secrets" >&2
  exit 1
fi

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

if [ "$DRY_RUN" -eq 1 ]; then
  echo "install: dry run, no changes will be made"
fi

if [ ! -f .env ]; then
  if [ -z "${HP_DECOY_HOSTNAME:-}" ] || [ -z "${HP_HOOKS_HOSTNAME:-}" ]; then
    echo "install: set HP_DECOY_HOSTNAME and HP_HOOKS_HOSTNAME first" >&2
    echo "install: example: HP_DECOY_HOSTNAME=decoy.example.com HP_HOOKS_HOSTNAME=hooks.example.com ./deploy/install.sh" >&2
    exit 2
  fi
  if [ "$DRY_RUN" -eq 0 ]; then
    uv run python -c 'from pathlib import Path; from honeypot.preflight import generate_env; generate_env(Path(".env"))'
    set -a
    # shellcheck disable=SC1091
    . ./.env
    set +a
  fi
fi

PREFLIGHT_DIR="$(mktemp -d)"
trap 'rm -rf "$PREFLIGHT_DIR"' EXIT
set +e
HP_DATA_DIR="$PREFLIGHT_DIR" uv run python -m honeypot.cli preflight --non-interactive --ports 8080 2222
PREFLIGHT_STATUS=$?
set -e

if [ "$PREFLIGHT_STATUS" -ne 0 ]; then
  echo "install: preflight failed with status $PREFLIGHT_STATUS" >&2
  exit "$PREFLIGHT_STATUS"
fi

if [ "$DRY_RUN" -eq 1 ]; then
  echo "install: would run docker compose build && docker compose up -d"
  exit 0
fi

docker compose build
docker compose up -d

attempts=0
until docker compose exec -T app python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=3).status==200 else 1)"; do
  attempts=$((attempts + 1))
  if [ "$attempts" -ge 60 ]; then
    echo "install: health check timed out" >&2
    exit 1
  fi
  sleep 2
done

echo "install: complete"
echo "install: open the admin tunnel: ssh -N -L 8000:127.0.0.1:8000 <user>@<host>"
echo "install: open http://127.0.0.1:8000/admin, create the decoy services, then paste"
echo "install: each service token into HP_HTTP_DECOY_TOKEN / HP_COWRIE_TOKEN in .env"
echo "install: and run docker compose up -d to apply them"
