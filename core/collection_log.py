"""
Journal of the collection runs, in the threats database (table
collection_runs), written by the pipeline itself - whether it is started by
hand or by the planned collection (scripts/run_collection.py). Answers "when
did the last successful collection end?" for the API and the web front (Vague
D1 part 5). Older rows may carry the trigger "orchestrator" (removed before
v2.0.0).

status: running (started, not finished - or the process died), success
(every selected source collected), partial (finished, at least one source
failed), failed (the run stopped on an error).
"""

import json
import sqlite3
from datetime import datetime, timezone
from typing import Optional

STATUSES = ("running", "success", "partial", "failed")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS collection_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    trigger TEXT,
    options TEXT,
    source_counts TEXT,
    failed_sources TEXT,
    inserted INTEGER,
    updated INTEGER,
    error TEXT,
    ranges TEXT
)
"""
# ranges (JSON, 2026-12-28): version ranges of the run's new rows (loaded /
# pending / no_source), of the pending rows tried again, and the rows still
# pending after the run (core.range_sources).


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ensure_table(conn):
    conn.execute(_SCHEMA)
    if not any(r[1] == "ranges" for r in conn.execute("PRAGMA table_info(collection_runs)")):
        conn.execute("ALTER TABLE collection_runs ADD COLUMN ranges TEXT")


def start_run(db_path, trigger="manual", options=None) -> int:
    conn = sqlite3.connect(db_path)
    try:
        ensure_table(conn)
        cur = conn.execute("INSERT INTO collection_runs (started_at, status, trigger, options) VALUES (?, ?, ?, ?)",
                           (_now(), "running", trigger, json.dumps(options or {}, default=str)))
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def finish_run(db_path, run_id, status, source_counts=None, failed_sources=None, inserted=None, updated=None,
               error=None, ranges=None):
    if status not in STATUSES[1:]:
        raise ValueError(f"unknown final status {status!r}")
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("UPDATE collection_runs SET finished_at = ?, status = ?, source_counts = ?, failed_sources = ?, "
                     "inserted = ?, updated = ?, error = ?, ranges = ? WHERE id = ?",
                     (_now(), status, json.dumps(source_counts or {}), json.dumps(failed_sources or []),
                      inserted, updated, error, json.dumps(ranges) if ranges is not None else None, run_id))
        conn.commit()
    finally:
        conn.close()


def _row(r):
    if r is None:
        return None
    keys = ("id", "started_at", "finished_at", "status", "trigger", "source_counts", "failed_sources",
            "inserted", "updated")
    d = dict(zip(keys, r))
    for k in ("source_counts", "failed_sources"):
        d[k] = json.loads(d[k]) if d[k] else None
    return d


def last_runs(conn) -> dict:
    """{"last_success": run or None, "last_run": run or None} - read only.
    A database without the table (never collected since) gives None twice."""
    has = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'collection_runs'").fetchone()
    if not has:
        return {"last_success": None, "last_run": None}
    cols = "id, started_at, finished_at, status, trigger, source_counts, failed_sources, inserted, updated"
    ok = conn.execute(f"SELECT {cols} FROM collection_runs WHERE status = 'success' "
                      "ORDER BY finished_at DESC, id DESC LIMIT 1").fetchone()
    last = conn.execute(f"SELECT {cols} FROM collection_runs ORDER BY id DESC LIMIT 1").fetchone()
    return {"last_success": _row(ok), "last_run": _row(last)}


def last_success_time(conn) -> Optional[str]:
    run = last_runs(conn)["last_success"]
    return run["finished_at"] if run else None


STALE_AFTER_HOURS = 48


def freshness(conn, now: Optional[datetime] = None, threshold_hours: int = STALE_AFTER_HOURS) -> dict:
    """Age of the last successful collection (status success): stale when it
    ended more than threshold_hours ago, or when there is none."""
    last = last_success_time(conn)
    if not last:
        return {"last_success_at": None, "age_hours": None, "stale": True, "threshold_hours": threshold_hours}
    now = now or datetime.now(timezone.utc)
    ended = datetime.fromisoformat(last)
    ended = ended if ended.tzinfo else ended.replace(tzinfo=timezone.utc)
    age = (now - ended).total_seconds() / 3600
    return {"last_success_at": last, "age_hours": round(age, 1), "stale": age > threshold_hours,
            "threshold_hours": threshold_hours}
