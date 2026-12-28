"""
Catch-up of the version ranges of the vulnerability rows created after the
December load (2026-12-24 13:02 UTC), which no collection gave ranges to
until the fix of 2026-12-28 (core.range_sources).

    python scripts/maintenance/backfill_ranges_2026_12.py              # dry run (cache, then network)
    python scripts/maintenance/backfill_ranges_2026_12.py --no-fetch   # dry run from the cache only
    python scripts/maintenance/backfill_ranges_2026_12.py --apply      # writes (with approval only)

Targets: real vulnerability rows created after the load with no range
check yet (table range_checks), reference rows first. For each, the same
rule as a collection: its OSV record, or the NVD and CNA records of its
CVE, from the December cache (data/range_cache) first, then the network
(NVD through the NVD scraper: NVD_API_KEY, never printed, and its request
spacing). A row whose duplicate group already has ranges needs no call.

Dry run (default): the database is not written (the fetched records go to
the cache). The JSON log gives, before and after, the reference rows with
no range in their group, and those of them that are AI-relevant.

--apply, under the write lock: backup (core.db_backup), a small trial
(--trial rows, stored, committed, read back), then every other target, a
JSON log, then a second pass from the cache only that must add 0 ranges.
Ranges are only added (INSERT OR IGNORE); a row whose lookup failed or
whose sources give no range is stored as 'pending' in range_checks, and
the next collection tries it again.

Exit codes: 0 done (a dry run, or an apply whose second pass added 0),
1 the second pass added ranges, 3 the write lock is taken.
"""

import argparse
import json
import os
import sqlite3
import sys
from collections import Counter
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core import range_sources as RS  # noqa: E402
from core.db_backup import backup_db  # noqa: E402
from core.paths import LOG_DIR, THREATS_DB  # noqa: E402
from core.write_lock import locked_main  # noqa: E402

LOAD_AT = "2026-12-24 13:02:00"     # threats.created_at is UTC 'YYYY-MM-DD HH:MM:SS'
REAL_VULN = "COALESCE(t.is_synthetic, 0) = 0 AND t.item_type = 'vulnerability'"
GROUP_REASON = RS.GROUP_REASON


def _rows(conn, sql, args=()):
    previous = conn.row_factory
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql, args)]
    finally:
        conn.row_factory = previous


def targets(conn, since=LOAD_AT):
    """Rows created after the load and never checked, reference rows first."""
    have_checks = conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'range_checks'").fetchone()
    unchecked = "AND t.threat_id NOT IN (SELECT threat_id FROM range_checks)" if have_checks else ""
    return _rows(conn, f"SELECT t.* FROM threats t WHERE {REAL_VULN} AND t.created_at > ? {unchecked} "
                       "ORDER BY (t.duplicate_of IS NOT NULL), t.id", (since,))


def state(conn, since=LOAD_AT, extra=None) -> dict:
    """Reference rows (not a duplicate) whose group has no range: created after the load, and in all;
    with how many are AI-relevant. extra: {group key: True} of ranges computed but not stored (dry run)."""
    extra = extra or {}
    have = conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'affected_ranges'").fetchone()
    grouped = set()
    if have:
        grouped = {r[0] for r in conn.execute(
            "SELECT DISTINCT COALESCE(t.canonical_id, t.threat_id) FROM affected_ranges r "
            "JOIN threats t ON t.threat_id = r.threat_id")}
    out = {}
    for name, cond, args in (("created_after_load", "AND t.created_at > ?", (since,)), ("all", "", ())):
        refs = conn.execute(f"SELECT COALESCE(t.canonical_id, t.threat_id), t.ai_relevant FROM threats t "
                            f"WHERE {REAL_VULN} AND t.duplicate_of IS NULL {cond}", args).fetchall()
        missing = [(k, ai) for k, ai in refs if k not in grouped and not extra.get(k)]
        out[name] = {"reference_rows": len(refs), "without_range": len(missing),
                     "without_range_ai_relevant": sum(1 for _, ai in missing if ai)}
    return out


def dry_run(conn, sources, rows):
    """What --apply would store, without writing the database."""
    groups_done, entries = {}, []
    for row in rows:
        key = row.get("canonical_id") or row["threat_id"]
        if groups_done.get(key) or RS.group_has_ranges(conn, row):
            entries.append({"threat_id": row["threat_id"], "status": "loaded", "ranges": 0,
                            "reason": GROUP_REASON})
            continue
        found, status, reason = sources.ranges_for(row)
        if found:
            groups_done[key] = True
        entries.append({"threat_id": row["threat_id"], "status": status, "ranges": len(found), "reason": reason})
    return entries, groups_done


def run(db, apply=False, fetch=True, trial=20, max_calls=5000, cache_dir=None, log_dir=None, sources=None,
        out=print):
    cache_dir = cache_dir or os.path.join(os.path.dirname(os.path.abspath(db)), "range_cache")
    report = {"db": db, "apply": apply, "fetch": fetch, "load_at_utc": LOAD_AT,
              "at": datetime.now().isoformat(timespec="seconds")}
    src = sources or RS.RangeSources(cache_dir, max_calls=max_calls, offline=False if fetch else True)
    try:
        if not apply:
            ro = sqlite3.connect(f"file:{os.path.abspath(db)}?mode=ro", uri=True)
            try:
                rows = targets(ro)
                report["targets"] = len(rows)
                report["before"] = state(ro)
                entries, groups = dry_run(ro, src, rows)
                report["after_expected"] = state(ro, extra=groups)
            finally:
                ro.close()
        else:
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            report["backup"] = backup_db(db, os.path.join(os.path.dirname(os.path.abspath(db)),
                                                          f"threats_before_range_backfill_{stamp}.bak"))
            conn = sqlite3.connect(db)
            try:
                RS.ensure_tables(conn)
                rows = targets(conn)
                report["targets"] = len(rows)
                report["before"] = state(conn)
                entries = []
                chosen = rows[:: max(1, len(rows) // trial)][:trial] if trial and rows else []
                for row in chosen:
                    entries.append(RS.check_row(conn, src, row))
                conn.commit()
                ids = [r["threat_id"] for r in chosen]
                back = conn.execute(f"SELECT COUNT(*) FROM range_checks WHERE threat_id IN "
                                    f"({', '.join('?' for _ in ids)})", ids).fetchone()[0] if ids else 0
                report["trial"] = {"rows": ids, "read_back": back, **RS.summary(entries)}
                out(f"TRIAL: {len(ids)} rows, read back {back}, {report['trial']}")
                for row in targets(conn):
                    entries.append(RS.check_row(conn, src, row))
                conn.commit()
                report["after"] = state(conn)
                # second pass, from the cache only, over the same decisions: the rows that asked their
                # sources are asked again and nothing more may be added (a duplicate left to its group
                # is not asked: its group already holds the ranges)
                offline = RS.RangeSources(cache_dir, offline=True)
                try:
                    again = 0
                    asked = [e["threat_id"] for e in entries if e["reason"] != GROUP_REASON]
                    for tid in asked:
                        row = _rows(conn, "SELECT * FROM threats WHERE threat_id = ?", (tid,))[0]
                        found, _, _ = offline.ranges_for(row)
                        again += RS.insert_ranges(conn, found, RS._now())
                    conn.commit()
                finally:
                    offline.close()
                report["second_pass_added"] = again
                report["integrity_check"] = conn.execute("PRAGMA quick_check").fetchone()[0]
            finally:
                conn.close()
    finally:
        if sources is None:
            src.close()
    report["result"] = RS.summary(entries)
    report["reasons"] = dict(Counter(e["reason"].split(" (")[0] for e in entries).most_common(20))
    report["live_calls"] = src.calls
    report["lookups"] = dict(src.lookups)
    report["rows"] = entries
    log_dir = log_dir or LOG_DIR
    os.makedirs(log_dir, exist_ok=True)
    path = os.path.join(log_dir, f"range_backfill_{'apply' if apply else 'dryrun'}_"
                                 f"{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1, ensure_ascii=False)
    report["log"] = path
    return report


def main() -> int:
    p = argparse.ArgumentParser(description="Version ranges of the rows created after the December load "
                                            "(dry run by default)")
    p.add_argument("--db", default=THREATS_DB)
    p.add_argument("--apply", action="store_true")
    p.add_argument("--no-fetch", action="store_true", help="the December cache only, no network")
    p.add_argument("--trial", type=int, default=20)
    p.add_argument("--max-calls", type=int, default=5000)
    a = p.parse_args()
    try:
        from dotenv import load_dotenv
        load_dotenv(os.path.join(ROOT, "config", ".env.local"), override=False)
    except ImportError:
        pass
    r = run(a.db, apply=a.apply, fetch=not a.no_fetch, trial=a.trial, max_calls=a.max_calls)
    after = r.get("after") or r.get("after_expected")
    for when, s in (("before", r["before"]), ("after" if a.apply else "after (expected)", after)):
        for scope in ("created_after_load", "all"):
            v = s[scope]
            print(f"{when:<17} {scope:<19} reference rows {v['reference_rows']}, without range "
                  f"{v['without_range']} (AI-relevant {v['without_range_ai_relevant']})")
    print(f"targets {r['targets']}: {r['result']}; live calls {r['live_calls']}")
    if a.apply:
        print(f"second pass added {r['second_pass_added']}, integrity {r['integrity_check']}, "
              f"backup {r['backup']}")
    print(f"log: {r['log']}")
    return 1 if a.apply and r["second_pass_added"] else 0


if __name__ == "__main__":
    sys.exit(locked_main(main, "backfill_ranges", only_with="--apply"))
