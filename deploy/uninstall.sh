#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_DIR"

PROJECT="${HP_PROJECT:-honeypot}"
PURGE=0
YES=0
DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --purge-data) PURGE=1 ;;
    --yes) YES=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --project)
      echo "uninstall: pass the project with HP_PROJECT instead" >&2
      exit 2
      ;;
    *)
      echo "uninstall: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

if ! command -v uv >/dev/null 2>&1; then
  echo "uninstall: uv is required" >&2
  exit 1
fi

ARGS=(--project "$PROJECT")
if [ "$PURGE" -eq 1 ]; then
  ARGS+=(--purge-data)
fi
if [ "$YES" -eq 1 ]; then
  ARGS+=(--yes)
fi

set +e
PLAN="$(uv run python -m honeypot.ops.uninstall "${ARGS[@]}")"
STATUS=$?
set -e

if [ "$STATUS" -ne 0 ]; then
  echo "$PLAN" >&2
  exit "$STATUS"
fi

while IFS= read -r command; do
  [ -z "$command" ] && continue
  echo "+ $command"
  if [ "$DRY_RUN" -eq 0 ]; then
    bash -c "$command"
  fi
done <<< "$PLAN"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "uninstall: dry run complete; no changes made"
fi
