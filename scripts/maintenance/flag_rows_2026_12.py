"""
Add a marker (core.data_quality.RECORD_FLAGS) to record_flags of given rows
(Vague D1bis). Nothing deleted, no other column changed.

Rows are selected by threat_id (--ids) or by source (--source). Every id
must exist, otherwise nothing is done.

DRY-RUN BY DEFAULT: read-only, not even a schema change. --apply: backup
(data/threats_before_flag_<flag>_<ts>.bak), then record_flags only; change
log in logs/. Idempotent: rows already carrying the flag are not changed.

Usage (repo root):
    python scripts/maintenance/flag_rows_2026_12.py --flag role_review --ids ATLAS-AML.T0052 ... [--apply]
    python scripts/maintenance/flag_rows_2026_12.py --flag source_disabled --source "MITRE ATT&CK" [--apply]
"""

import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db  # noqa: E402
from core.data_quality import RECORD_FLAGS, add_flag, ensure_columns  # noqa: E402


def flag_rows(db_path, flag, ids=None, source=None, apply=False, log_dir=None, reason=None):
    if flag not in RECORD_FLAGS:
        raise ValueError(f"unknown flag {flag!r}; known: {RECORD_FLAGS}")
    if bool(ids) == bool(source):
        raise ValueError("give either ids or source")
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    has_col = "record_flags" in {r[1] for r in conn.execute("PRAGMA table_info(threats)")}
    col = "record_flags" if has_col else "NULL"
    if ids:
        marks = ",".join("?" * len(ids))
        rows = conn.execute(f"SELECT id, threat_id, source, {col} FROM threats WHERE threat_id IN ({marks})",
                            list(ids)).fetchall()
    else:
        rows = conn.execute(f"SELECT id, threat_id, source, {col} FROM threats WHERE source = ?",
                            (source,)).fetchall()
    conn.close()
    missing = sorted(set(ids or []) - {r[1] for r in rows})
    if missing:
        return {"status": "aborted_missing_ids", "missing": missing, "to_flag": 0}
    changes = [{"id": rid, "threat_id": tid, "source": src, "before": flags, "after": add_flag(flags, flag)}
               for rid, tid, src, flags in rows if add_flag(flags, flag) != (flags or "[]")]
    report = {"db": db_path, "mode": "apply" if apply else "dry-run", "flag": flag, "reason": reason,
              "selected": len(rows), "to_flag": len(changes), "status": "complete", "changes": changes}
    if apply and changes:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup = os.path.join(os.path.dirname(db_path), f"threats_before_flag_{flag}_{stamp}.bak")
        backup = backup_db(db_path, backup)
        conn = sqlite3.connect(db_path)
        ensure_columns(conn)
        conn.executemany("UPDATE threats SET record_flags = ? WHERE id = ?",
                         [(c["after"], c["id"]) for c in changes])
        conn.commit()
        conn.close()
        log_dir = log_dir or os.path.join(ROOT, "logs")
        os.makedirs(log_dir, exist_ok=True)
        log = os.path.join(log_dir, f"flag_{flag}_{stamp}.json")
        with open(log, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=1)
        report.update({"backup": backup, "log": log})
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Add a record_flags marker (dry run by default)")
    parser.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    parser.add_argument("--flag", required=True, choices=RECORD_FLAGS)
    parser.add_argument("--ids", nargs="+")
    parser.add_argument("--source")
    parser.add_argument("--reason")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    rep = flag_rows(args.db, args.flag, ids=args.ids, source=args.source, apply=args.apply, reason=args.reason)
    if rep["status"] != "complete":
        print(f"ABORTED - unknown threat_id(s): {rep['missing']} - nothing done")
        return 1
    print(f"FLAG {args.flag} - {rep['mode'].upper()} - selected {rep['selected']}, to flag {rep['to_flag']}")
    for c in rep["changes"]:
        print(f"  {c['source']:14} {c['threat_id']}: {c['before']} -> {c['after']}")
    if rep.get("backup"):
        print(f"Backup: {rep['backup']}\nLog: {rep['log']}")
    return 0


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _sys.exit(locked_main(main, "flag_rows_2026_12", only_with="--apply"))
