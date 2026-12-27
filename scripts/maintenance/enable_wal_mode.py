"""
One-off manual maintenance script, not part of the automated pipeline (run from the
repository root).

Switch data/threats.db, data/monitoring.db, and data/auth.db from SQLite's default
rollback-journal mode to WAL (write-ahead log). Journal mode is stored in the database
file itself, so this only needs to run once per file - it is not something every
connection needs to set. Idempotent: safe to re-run (PRAGMA journal_mode=WAL on an
already-WAL database is a no-op that just reports the current mode back).

Why: readers (the API, the front through it) and writers (the pipeline, the maintenance scripts) open
the same files concurrently. In the default rollback-journal mode a writer holds an
exclusive lock for the duration of its transaction, so a concurrent reader can hit
"database is locked". WAL lets readers proceed against the last-committed snapshot
while a writer is active.
"""

import sqlite3

DB_PATHS = ['data/threats.db', 'data/monitoring.db', 'data/auth.db']


def main():
    for db_path in DB_PATHS:
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        mode = cursor.fetchone()[0]
        conn.close()
        print(f"{db_path}: journal_mode={mode}")


if __name__ == '__main__':
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _rc = locked_main(main, "enable_wal_mode")
    _sys.exit(EXIT_LOCKED if _rc == EXIT_LOCKED else 0)
