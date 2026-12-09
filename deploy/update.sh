#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_DIR"

DRY_RUN=0
if [ "${1:-}" = "--dry-run" ]; then
  DRY_RUN=1
fi

BACKUP_DIR="${HP_BACKUP_DIR:-./backups}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_FILE="$BACKUP_DIR/honeypot-$STAMP.tar.gz"
# Inside the container the data volume is writable; /tmp is a small tmpfs.
CONTAINER_BACKUP="/data/backups/honeypot-$STAMP.tar.gz"

run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "+ $*"
  else
    echo "+ $*"
    "$@"
  fi
}

mkdir -p "$BACKUP_DIR"

run docker compose exec -T app mkdir -p /data/backups
run docker compose exec -T app python -m honeypot.cli backup "$CONTAINER_BACKUP"
run docker compose cp "app:$CONTAINER_BACKUP" "$BACKUP_FILE"
run docker compose exec -T app rm -f "$CONTAINER_BACKUP"

if [ "$DRY_RUN" -eq 0 ]; then
  if [ ! -s "$BACKUP_FILE" ]; then
    echo "update: backup archive is missing or empty: $BACKUP_FILE" >&2
    exit 1
  fi
fi

run docker compose pull --ignore-buildable
run docker compose build
run docker compose run --rm app alembic upgrade head
run docker compose up -d

if [ "$DRY_RUN" -eq 1 ]; then
  echo "update: dry run complete; no changes made"
  exit 0
fi

attempts=0
until docker compose exec -T app python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=3).status==200 else 1)"; do
  attempts=$((attempts + 1))
  if [ "$attempts" -ge 60 ]; then
    echo "update: health check timed out; rollback backup: $BACKUP_FILE" >&2
    exit 1
  fi
  sleep 2
done

echo "update: complete"
echo "update: rollback backup kept at $BACKUP_FILE"
