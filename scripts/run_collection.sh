#!/bin/sh
# Planned collection for cron (Linux/macOS) or Git Bash (Windows): sources due
# only, under the database write lock, log in logs/collection_*.log.
# See DEPLOYMENT.md.
#   scripts/run_collection.sh [--dry-run]
# Exit codes: 0 done or nothing due, 1 run failed, 3 write lock taken,
# 4 a source failed, 5 no usable Python. Keys are read from config/.env.local
# by the script and never shown.
#
# Interpreter, first that runs and imports the project's dependencies:
# ASIF_PYTHON, .venv/Scripts/python.exe (Windows venv), .venv/bin/python,
# the "py -3" launcher, python3, python. The Microsoft Store shortcut
# ("Python was not found") fails the check and is skipped.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd) || exit 1
cd "$ROOT" || exit 1

CHECK='import sys, requests, dotenv; sys.exit(0 if sys.version_info >= (3, 9) else 1)'
TRIED=""
works() {  # $1 = interpreter, $2 = optional first argument (py -3)
  TRIED="$TRIED $1${2:+ $2};"
  if [ -n "${2:-}" ]; then "$1" "$2" -c "$CHECK" >/dev/null 2>&1; else "$1" -c "$CHECK" >/dev/null 2>&1; fi
}

PY="" PYARG=""
if [ -n "${ASIF_PYTHON:-}" ]; then
  if works "$ASIF_PYTHON"; then PY=$ASIF_PYTHON; fi
else
  for c in "$ROOT/.venv/Scripts/python.exe" "$ROOT/.venv/bin/python"; do
    if [ -x "$c" ] && works "$c"; then PY=$c; break; fi
  done
  if [ -z "$PY" ] && command -v py >/dev/null 2>&1 && works py -3; then PY=py PYARG=-3; fi
  if [ -z "$PY" ]; then
    for c in python3 python; do
      if command -v "$c" >/dev/null 2>&1 && works "$c"; then PY=$c; break; fi
    done
  fi
fi

if [ -z "$PY" ]; then
  echo "STOPPED (exit 5): no usable Python found (tried:$TRIED)." >&2
  echo "Each must run and import requests and dotenv. Create the project environment:" >&2
  echo "  python -m venv .venv && .venv/bin/python -m pip install -r requirements.txt   (Windows: .venv/Scripts/python.exe)" >&2
  echo "or set ASIF_PYTHON to the full path of an interpreter that has them." >&2
  exit 5
fi

export PYTHONUTF8=1 PYTHONIOENCODING=utf-8
if [ -n "$PYARG" ]; then
  exec "$PY" "$PYARG" "$ROOT/scripts/run_collection.py" "$@"
fi
exec "$PY" "$ROOT/scripts/run_collection.py" "$@"
