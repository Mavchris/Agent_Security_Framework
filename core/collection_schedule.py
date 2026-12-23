"""
Planned collection: which sources are due, read from the collection journal
(core.collection_log, table collection_runs). Read only.

A source is due when its last successful collection ended at least its
minimum interval ago, or when it was never collected. "Successful" means the
source is in the run's source_counts and not in its failed_sources, in a run
that finished (success or partial): a source that failed stays due and is
tried again at the next run; a source collected in a partial run is not
fetched again before its interval.

Frequencies (the brief of Vague D1 part 5):
- daily: NVD, GHSA/OSV (pipeline source "OSV"), EUVD and the CISA KEV
  catalogue. Interval 20 hours, so a nightly run is never skipped because the
  previous night's run ended a little later.
- monthly: MITRE ATLAS (one release a month). Interval 28 days.

The other pipeline sources (CVE, GitHub, ArXiv, CIRCL) are not planned: they
are collected by hand (python pipeline/process.py --only ...). Synthetic and
disabled sources are never planned.
"""

import json
from datetime import datetime, timedelta, timezone
from typing import Optional

FREQUENCIES = {"daily": timedelta(hours=20), "monthly": timedelta(days=28)}
PLANNED = {"NVD": "daily", "OSV": "daily", "EUVD": "daily", "KEV": "daily", "ATLAS": "monthly"}
NOT_PLANNED = ("CVE", "GitHub", "ArXiv", "CIRCL")


def _parse(ts: str) -> datetime:
    t = datetime.fromisoformat(ts)
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def last_collected(conn) -> dict:
    """{pipeline source: ISO time of its last successful collection}."""
    has = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'collection_runs'").fetchone()
    if not has:
        return {}
    out = {}
    rows = conn.execute("SELECT finished_at, source_counts, failed_sources FROM collection_runs "
                        "WHERE status IN ('success', 'partial') AND finished_at IS NOT NULL").fetchall()
    for finished_at, counts, failed in rows:
        failed = set(json.loads(failed) if failed else [])
        for source in (json.loads(counts) if counts else {}):
            if source in failed:
                continue
            if source not in out or _parse(finished_at) > _parse(out[source]):
                out[source] = finished_at
    return out


def due_sources(conn, now: Optional[datetime] = None) -> dict:
    """{"due": [sources, in PLANNED order], "sources": {source: {frequency,
    last_success, next_due, due}}}."""
    now = now or datetime.now(timezone.utc)
    last = last_collected(conn)
    detail, due = {}, []
    for source, freq in PLANNED.items():
        prev = last.get(source)
        next_due = _parse(prev) + FREQUENCIES[freq] if prev else None
        is_due = next_due is None or now >= next_due
        detail[source] = {"frequency": freq, "last_success": prev,
                          "next_due": next_due.isoformat(timespec="seconds") if next_due else None,
                          "due": is_due}
        if is_due:
            due.append(source)
    return {"due": due, "sources": detail}
