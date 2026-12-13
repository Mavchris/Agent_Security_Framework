"""
Fill item_type for rows stored before the column existed (Vague D1bis),
with the same rule as the pipeline (core.data_quality.item_type_for):
vulnerability (CVE, NVD, EUVD, CNVD, FSTEC, JVN, CERT-FR, GHSA, OSV),
incident (OSV MAL-*, ATLAS case studies), technique (ATLAS techniques,
MITRE ATT&CK), research (ArXiv), tool (GitHub). Synthetic placeholder
sources (Censys, OpenCTI, MISP) stay NULL: they are not real items.

DRY-RUN BY DEFAULT: read-only, not even a schema change. --apply: backup
(data/threats_before_item_type_<ts>.bak), then item_type only, only where
NULL; change log in logs/. Idempotent.

Usage (repo root):
    python scripts/maintenance/backfill_item_type_2026_12.py [--apply]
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
from core.data_quality import ensure_columns, item_type_for  # noqa: E402


def backfill(db_path, apply=False, log_dir=None):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    has_col = "item_type" in {r[1] for r in conn.execute("PRAGMA table_info(threats)")}
    rows = conn.execute("SELECT id, source, threat_id FROM threats"
                        + (" WHERE item_type IS NULL" if has_col else "")).fetchall()
    conn.close()
    changes = [(rid, src, tid, item_type_for(src, tid)) for rid, src, tid in rows]
    to_write = [c for c in changes if c[3]]
    summary = Counter((c[1], c[3]) for c in changes)
    report = {"db": db_path, "mode": "apply" if apply else "dry-run", "selected": len(rows),
              "to_write": len(to_write), "left_null": len(changes) - len(to_write),
              "by_source": [{"source": s, "item_type": t, "rows": n} for (s, t), n in sorted(summary.items(), key=str)]}
    if apply and to_write:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup = os.path.join(os.path.dirname(db_path), f"threats_before_item_type_{stamp}.bak")
        backup = backup_db(db_path, backup)
        conn = sqlite3.connect(db_path)
        ensure_columns(conn)
        conn.executemany("UPDATE threats SET item_type = ? WHERE id = ? AND item_type IS NULL",
                         [(t, rid) for rid, _, _, t in to_write])
        conn.commit()
        conn.close()
        log_dir = log_dir or os.path.join(ROOT, "logs")
        os.makedirs(log_dir, exist_ok=True)
        log = os.path.join(log_dir, f"item_type_{stamp}.json")
        report["changes"] = [{"id": rid, "threat_id": tid, "item_type": t} for rid, _, tid, t in to_write]
        with open(log, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=1)
        report.update({"backup": backup, "log": log})
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Backfill item_type (dry run by default)")
    parser.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    rep = backfill(args.db, apply=args.apply)
    print(f"ITEM_TYPE BACKFILL - {rep['mode'].upper()} - selected {rep['selected']}, "
          f"to write {rep['to_write']}, left NULL {rep['left_null']}")
    for r in rep["by_source"]:
        print(f"  {r['source']:14} -> {str(r['item_type']):13} {r['rows']:5}")
    if rep.get("backup"):
        print(f"Backup: {rep['backup']}\nLog: {rep['log']}")
    return 0


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _sys.exit(locked_main(main, "backfill_item_type_2026_12", only_with="--apply"))
