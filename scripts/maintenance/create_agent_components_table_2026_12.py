"""
One-off maintenance (Vague E step 6): create the agent_components table
(core/inventory.SCHEMA), where the scanner keeps each registered agent's
inventory. Adds a table and its index; no existing row is read or changed.

    python scripts/maintenance/create_agent_components_table_2026_12.py           # dry run on a copy
    python scripts/maintenance/create_agent_components_table_2026_12.py --apply   # writes data/threats.db

--apply, under the write lock: backup through core/db_backup, creation,
second pass (must change nothing), PRAGMA quick_check, JSON report in logs/.
"""

import argparse
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db  # noqa: E402
from core.inventory import SCHEMA  # noqa: E402
from core.paths import THREATS_DB  # noqa: E402
from core.write_lock import locked_main  # noqa: E402


def state(conn) -> dict:
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'index')")}
    rows = {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in ("threats", "registered_agents", "scan_results") if t in tables}
    return {"agent_components": "agent_components" in tables, "index": "idx_components_agent" in tables,
            "rows": rows}


def create(db) -> dict:
    conn = sqlite3.connect(db)
    try:
        before = state(conn)
        conn.executescript(SCHEMA)
        conn.commit()
        after = state(conn)
        return {"before": before, "after": after, "created": not before["agent_components"]}
    finally:
        conn.close()


def run(db, apply, log_dir=None) -> dict:
    tmp = None if apply else tempfile.mkdtemp(prefix="asif_components_dry_")
    try:
        return _run(db, apply, tmp, log_dir)
    finally:
        _remove_dry_run_folder(tmp)


def _remove_dry_run_folder(tmp):
    """The dry run works on a full copy of the database in a temporary folder:
    removed after the run, whether it succeeded or failed."""
    if tmp is None:
        return
    shutil.rmtree(tmp, ignore_errors=True)
    if os.path.exists(tmp):
        print(f"WARNING: could not remove the dry-run copy {tmp}; delete it by hand", file=sys.stderr)


def _run(db, apply, tmp, log_dir=None) -> dict:
    report = {"started": datetime.now().isoformat(timespec="seconds"), "apply": apply, "db": db}
    if apply:
        report["backup"] = backup_db(db, os.path.join(os.path.dirname(os.path.abspath(db)),
                                                      f"threats_before_agent_components_{datetime.now():%Y%m%d_%H%M%S}.bak"))
        work = db
    else:
        work = backup_db(db, os.path.join(tmp, "threats.db"))
        report["dry_run_copy"] = work + " (removed after the run)"
    report["pass_1"] = create(work)
    report["pass_2"] = create(work)
    conn = sqlite3.connect(work)
    try:
        report["integrity_check"] = conn.execute("PRAGMA quick_check").fetchone()[0]
    finally:
        conn.close()
    report["finished"] = datetime.now().isoformat(timespec="seconds")
    log_dir = log_dir or os.path.join(ROOT, "logs")
    os.makedirs(log_dir, exist_ok=True)
    path = os.path.join(log_dir, f"agent_components_{'apply' if apply else 'dryrun'}_{datetime.now():%Y%m%d_%H%M%S}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1, ensure_ascii=False)
    report["log"] = path
    return report


def main() -> int:
    p = argparse.ArgumentParser(description="Create the agent_components table (dry run by default)")
    p.add_argument("--db", default=THREATS_DB)
    p.add_argument("--apply", action="store_true")
    a = p.parse_args()
    r = run(a.db, a.apply)
    print(f"pass 1: created={r['pass_1']['created']} rows before {r['pass_1']['before']['rows']} "
          f"after {r['pass_1']['after']['rows']}")
    print(f"pass 2: created={r['pass_2']['created']} (must be False)")
    print(f"integrity: {r['integrity_check']}\nlog: {r['log']}")
    ok = (r["integrity_check"] == "ok" and not r["pass_2"]["created"]
          and r["pass_1"]["before"]["rows"] == r["pass_1"]["after"]["rows"])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(locked_main(main, "create_agent_components", only_with="--apply"))
