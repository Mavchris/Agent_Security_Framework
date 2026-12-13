"""
Severity "not applicable" for items that are not rated flaws (Vague D1bis):
GitHub repositories (tool) and ArXiv papers (research) get severity
'unknown' and severity_source 'not_applicable'. Their old values were not
measurements (GitHub: stars; ArXiv: 'medium' for every paper) and made
them count as critical/high threats in the dashboards.

The previous severity / severity_source of each row is kept in the change
log. Only these two columns change; nothing deleted.

DRY-RUN BY DEFAULT: read-only. --apply: backup
(data/threats_before_severity_na_<ts>.bak), then the update; change log in
logs/. Idempotent.

Usage (repo root):
    python scripts/maintenance/severity_not_applicable_2026_12.py [--apply]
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

from core.db_backup import backup_db  # noqa: E402

SOURCES = ("GitHub", "ArXiv")


def migrate(db_path, apply=False, log_dir=None):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    rows = conn.execute(
        f"SELECT id, source, threat_id, severity, severity_source FROM threats "
        f"WHERE source IN ({','.join('?' * len(SOURCES))}) "
        f"AND NOT (severity = 'unknown' AND severity_source = 'not_applicable')", SOURCES).fetchall()
    conn.close()
    before = Counter((r[1], r[3], r[4]) for r in rows)
    report = {"db": db_path, "mode": "apply" if apply else "dry-run", "to_change": len(rows),
              "before": [{"source": s, "severity": sev, "severity_source": ss, "rows": n}
                         for (s, sev, ss), n in sorted(before.items(), key=str)]}
    if apply and rows:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup = os.path.join(os.path.dirname(db_path), f"threats_before_severity_na_{stamp}.bak")
        backup = backup_db(db_path, backup)
        conn = sqlite3.connect(db_path)
        conn.executemany("UPDATE threats SET severity = 'unknown', severity_source = 'not_applicable' "
                         "WHERE id = ?", [(r[0],) for r in rows])
        conn.commit()
        conn.close()
        report["changes"] = [{"id": r[0], "source": r[1], "threat_id": r[2], "severity_before": r[3],
                              "severity_source_before": r[4]} for r in rows]
        log_dir = log_dir or os.path.join(ROOT, "logs")
        os.makedirs(log_dir, exist_ok=True)
        log = os.path.join(log_dir, f"severity_na_{stamp}.json")
        with open(log, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=1)
        report.update({"backup": backup, "log": log})
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="GitHub/ArXiv severity -> not_applicable (dry run by default)")
    parser.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    rep = migrate(args.db, apply=args.apply)
    print(f"SEVERITY NOT_APPLICABLE - {rep['mode'].upper()} - rows to change: {rep['to_change']}")
    for b in rep["before"]:
        print(f"  {b['source']:7} {b['severity']:9} {b['severity_source']:10} {b['rows']:4}")
    if rep.get("backup"):
        print(f"Backup: {rep['backup']}\nLog: {rep['log']}")
    return 0


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _sys.exit(locked_main(main, "severity_not_applicable_2026_12", only_with="--apply"))
