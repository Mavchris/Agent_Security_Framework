"""
Restore data/threats.db from one of its backups.

    python scripts/maintenance/restore_db_backup.py --from data/<backup>.bak            # dry run
    python scripts/maintenance/restore_db_backup.py --from data/<backup>.bak --apply

Dry run (default): integrity check of the backup, table-by-table row counts
of the live database and of the backup, and nothing else.

--apply, under the database write lock:
  1. the current state is backed up first (core.db_backup.backup_db,
     data/threats_before_restore_<timestamp>.bak): nothing is lost;
  2. the backup's content replaces the live database through SQLite's
     backup API (WAL handled; the backup file itself is opened read-only and
     never modified);
  3. PRAGMA integrity_check on the result, and a table-by-table comparison
     with the backup (row count and content digest);
  4. a JSON log in logs/.
A second dry run afterwards shows zero difference.
"""

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db, open_backup  # noqa: E402
from core.write_lock import locked_main  # noqa: E402

DEFAULT_DB = os.path.join(ROOT, "data", "threats.db")


def table_digests(conn: sqlite3.Connection) -> dict:
    """{table: (row count, sha256 of every row in rowid order)}."""
    out = {}
    tables = [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    for t in tables:
        h = hashlib.sha256()
        n = 0
        for row in conn.execute(f"SELECT * FROM [{t}] ORDER BY rowid"):
            h.update(repr(row).encode("utf-8"))
            n += 1
        out[t] = (n, h.hexdigest())
    return out


def differences(live: dict, backup: dict) -> list:
    rows = []
    for t in sorted(set(live) | set(backup)):
        a, b = live.get(t), backup.get(t)
        if a != b:
            rows.append({"table": t, "live_rows": a[0] if a else None,
                         "backup_rows": b[0] if b else None})
    return rows


def restore(db_path: str, src_path: str, apply: bool, log_dir: str, backup_dir: str = None) -> dict:
    src = open_backup(src_path)
    try:
        check = src.execute("PRAGMA integrity_check").fetchone()[0]
        if check != "ok":
            raise sqlite3.DatabaseError(f"backup {src_path} fails its integrity check: {check}")
        want = table_digests(src)
        live = sqlite3.connect(f"file:{os.path.abspath(db_path)}?mode=ro", uri=True)
        try:
            before = differences(table_digests(live), want)
        finally:
            live.close()
        report = {"db": db_path, "from": src_path, "apply": apply,
                  "at": datetime.now().isoformat(timespec="seconds"),
                  "differences_before": before}
        if not apply or not before:
            report["written"] = False
            return report
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_dir = backup_dir or os.path.dirname(os.path.abspath(db_path))
        report["safety_backup"] = backup_db(
            db_path, os.path.join(backup_dir, f"threats_before_restore_{stamp}.bak"))
        dst = sqlite3.connect(db_path)
        try:
            src.backup(dst)
            dst.commit()
            report["integrity_check"] = dst.execute("PRAGMA integrity_check").fetchone()[0]
            report["differences_after"] = differences(table_digests(dst), want)
        finally:
            dst.close()
        report["written"] = True
        os.makedirs(log_dir, exist_ok=True)
        path = os.path.join(log_dir, f"restore_db_{stamp}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        report["log"] = path
        return report
    finally:
        src.close()


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--from", dest="src", required=True, help="backup file to restore")
    p.add_argument("--db", default=DEFAULT_DB)
    p.add_argument("--apply", action="store_true")
    a = p.parse_args()
    r = restore(a.db, a.src, a.apply, os.path.join(ROOT, "logs"))
    print(("APPLY" if a.apply else "DRY RUN") + f": {a.db} <- {a.src}")
    for d in r["differences_before"]:
        print(f"  {d['table']}: live {d['live_rows']} rows, backup {d['backup_rows']} rows")
    if not r["differences_before"]:
        print("  no difference: nothing to do")
    if r.get("written"):
        print(f"  current state saved first: {r['safety_backup']}")
        print(f"  integrity_check: {r['integrity_check']}; "
              f"differences after: {len(r['differences_after'])}; log: {r['log']}")
        if r["integrity_check"] != "ok" or r["differences_after"]:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(locked_main(main, "restore_db_backup", only_with="--apply"))
