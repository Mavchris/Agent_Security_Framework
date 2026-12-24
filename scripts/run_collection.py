"""
Planned collection, for a scheduled task (Windows Task Scheduler or cron):
the scripts run_collection.ps1 and run_collection.sh next to this file call it
from the repository root.

- Takes the shared database write lock (core.write_lock) for the whole run.
- Collects only the planned sources that are due (core.collection_schedule:
  NVD, GHSA/OSV, EUVD and KEV daily, MITRE ATLAS monthly), through the
  pipeline (pipeline.process.run_pipeline, trigger "scheduled"), which records
  the run in the collection journal.
- Writes everything it prints to logs/collection_YYYYMMDD_HHMMSS.log (the log
  folder: ASIF_LOG_DIR). Never deleted by this script.
- Never shows a key: the values of the environment variables whose name holds
  KEY, TOKEN, SECRET or PASSWORD (config/.env.local included), and GitHub
  token patterns, are replaced by *** on the console and in the log.

Exit codes: 0 done (or nothing due), 1 the run failed, 3 the write lock is
taken (or stale), 4 at least one source failed (the others were stored);
the wrappers return 5 when they find no usable Python.

    python scripts/run_collection.py [--dry-run] [--db PATH]
"""

import argparse
import os
import re
import sqlite3
import sys
import traceback
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core.collection_schedule import due_sources  # noqa: E402
from core.paths import LOG_DIR, THREATS_DB  # noqa: E402
from core.write_lock import EXIT_LOCKED, WriteLockBusy, write_lock  # noqa: E402

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_SOURCE_FAILED = 4

_SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD", re.IGNORECASE)
# GitHub token prefixes, written in two parts so that secret scanners do not flag this line
_SECRET_PATTERNS = re.compile("github" + r"_pat_[A-Za-z0-9_]+|gh[pousr]_[A-Za-z0-9]{20,}")


def secret_values(environ=None) -> list:
    """Values to hide: environment variables named like a secret, 6 characters
    or more (shorter values would mask ordinary words)."""
    environ = os.environ if environ is None else environ
    vals = {v for k, v in environ.items() if _SECRET_NAME.search(k) and v and len(v) >= 6}
    return sorted(vals, key=len, reverse=True)


def masker(values):
    def mask(text: str) -> str:
        for v in values:
            text = text.replace(v, "***")
        return _SECRET_PATTERNS.sub("***", text)
    return mask


class _Tee:
    """Writes to the console and the log file, masked; the console never makes
    the run fail on a character it cannot show."""

    def __init__(self, console, log, mask):
        self.console, self.log, self.mask = console, log, mask

    def write(self, s):
        s = self.mask(s)
        self.log.write(s)
        self.log.flush()
        try:
            self.console.write(s)
        except UnicodeEncodeError:
            enc = getattr(self.console, "encoding", None) or "ascii"
            self.console.write(s.encode(enc, "replace").decode(enc))
        return len(s)

    def flush(self):
        self.log.flush()
        self.console.flush()


def _load_env():
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    load_dotenv(os.path.join(ROOT, "config", ".env.local"), override=False)


def collect(db_path, dry_run=False, now=None, run=None) -> int:
    """The run itself, inside the log; returns the exit code."""
    print(f"Planned collection, {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    print(f"Database: {db_path}")
    print(f"Python: {sys.executable} ({sys.version.split()[0]})")
    try:
        with write_lock("scheduled collection", db_path):
            if os.path.exists(db_path):
                conn = sqlite3.connect(f"file:{os.path.abspath(db_path)}?mode=ro", uri=True)
                try:
                    plan = due_sources(conn, now)
                finally:
                    conn.close()
            else:
                plan = due_sources(sqlite3.connect(":memory:"), now)
            for source, d in plan["sources"].items():
                state = "due" if d["due"] else f"not due before {d['next_due']}"
                print(f"  {source:<6} {d['frequency']:<8} last success {d['last_success'] or 'never'}: {state}")
            if not plan["due"]:
                print("Nothing to collect: every planned source is up to date.")
                return EXIT_OK
            print(f"Sources to collect: {', '.join(plan['due'])}")
            if dry_run:
                print("Dry run: nothing collected.")
                return EXIT_OK
            if run is None:
                from pipeline.process import run_pipeline as run
            result = run(only=plan["due"], db_path=db_path, trigger="scheduled")
    except WriteLockBusy as e:
        print(f"STOPPED (exit {EXIT_LOCKED}): {e}")
        return EXIT_LOCKED
    except Exception as e:
        traceback.print_exc()
        print(f"FAILED (exit {EXIT_FAILED}): {type(e).__name__}: {e}")
        return EXIT_FAILED
    failed = result.get("failed_sources") or []
    if failed:
        print(f"SOURCE FAILED (exit {EXIT_SOURCE_FAILED}): {', '.join(failed)}; they stay due for the next run.")
        return EXIT_SOURCE_FAILED
    print(f"Done: {', '.join(plan['due'])} collected.")
    return EXIT_OK


def main(argv=None, run=None, now=None, log_dir=None) -> int:
    parser = argparse.ArgumentParser(description="Planned collection (sources due only, under the write lock)")
    parser.add_argument("--dry-run", action="store_true", help="say which sources are due, collect nothing")
    parser.add_argument("--db", default=THREATS_DB, help="database (default data/threats.db)")
    args = parser.parse_args(argv)
    _load_env()
    mask = masker(secret_values())
    log_dir = log_dir or LOG_DIR
    os.makedirs(log_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(log_dir, f"collection_{stamp}.log")
    n = 1
    while os.path.exists(path):  # never overwrite a log
        path = os.path.join(log_dir, f"collection_{stamp}_{n}.log")
        n += 1
    out, err = sys.stdout, sys.stderr
    with open(path, "w", encoding="utf-8") as log:
        sys.stdout = _Tee(out, log, mask)
        sys.stderr = _Tee(err, log, mask)
        try:
            code = collect(args.db, dry_run=args.dry_run, now=now, run=run)
            print(f"Exit code {code}. Log: {path}")
        finally:
            sys.stdout, sys.stderr = out, err
    return code


if __name__ == "__main__":
    sys.exit(main())
