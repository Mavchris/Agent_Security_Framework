#!/bin/sh
# Planned collection for cron (Linux/macOS): sources due only, under the
# database write lock, log in logs/collection_*.log. See DEPLOYMENT.md.
#   scripts/run_collection.sh [--dry-run]
# Exit codes: 0 done or nothing due, 1 run failed, 3 write lock taken,
# 4 a source failed. Keys are read from config/.env.local by the script and
# never shown. ASIF_PYTHON chooses the interpreter (default: .venv, then python3).
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd) || exit 1
cd "$ROOT" || exit 1
if [ -n "${ASIF_PYTHON:-}" ]; then
  PY=$ASIF_PYTHON
elif [ -x "$ROOT/.venv/bin/python" ]; then
  PY="$ROOT/.venv/bin/python"
else
  PY=python3
fi
PYTHONUTF8=1 PYTHONIOENCODING=utf-8 exec "$PY" "$ROOT/scripts/run_collection.py" "$@"
