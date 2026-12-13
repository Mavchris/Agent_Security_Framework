"""
Mark GitHub rows whose repository no longer exists (Vague D1bis).

Each GitHub row without a publication date is checked again on
https://api.github.com/repositories/<id>: a 404 (deleted, or made private)
adds "source_unavailable" to record_flags. Nothing is deleted; no other
column changes.

GITHUB_TOKEN from the environment or config/.env.local, never printed.
DRY-RUN BY DEFAULT. --apply: backup (data/threats_before_github_unavailable_<ts>.bak),
then the flag only; change log in logs/. Trial first (--trial, default 3
rows, recorded in the log); an error there stops before any write.
Idempotent: already flagged rows are not changed again.

Usage (repo root):
    python scripts/maintenance/mark_github_unavailable_2026_12.py [--apply]
"""

import argparse
import json
import os
import sqlite3
import sys
import time
from datetime import datetime

import requests
from dotenv import load_dotenv

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db  # noqa: E402
from core.data_quality import add_flag, ensure_columns  # noqa: E402

REPO_URL = "https://api.github.com/repositories/{}"
FLAG = "source_unavailable"


def check(threat_id, headers, get=requests.get):
    """'unavailable' (404/451), 'available', or 'bad_id'."""
    if not threat_id.startswith("GH-") or not threat_id[3:].isdigit():
        return "bad_id"
    r = get(REPO_URL.format(threat_id[3:]), headers=headers, timeout=20)
    if r.status_code in (404, 451):
        return "unavailable"
    r.raise_for_status()
    return "available"


def mark(db_path, token, apply=False, get=requests.get, pause=0.2, log_dir=None, trial=3):
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "User-Agent": "AgentSecurityFramework"}
    # Read-only selection: a dry run never touches the database, not even
    # the schema (record_flags is read as NULL when the column is missing).
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    has_col = "record_flags" in {r[1] for r in conn.execute("PRAGMA table_info(threats)")}
    rows = conn.execute(f"SELECT id, threat_id, {'record_flags' if has_col else 'NULL'} FROM threats "
                        "WHERE source = 'GitHub' AND published_at IS NULL ORDER BY id").fetchall()
    conn.close()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results = []
    for i, (rid, tid, flags) in enumerate(rows):
        try:
            status = check(tid, headers, get=get)
        except Exception as e:  # the token is never in the message
            status, flags = "error", flags
            results.append({"id": rid, "threat_id": tid, "status": status, "error": type(e).__name__})
        else:
            already = FLAG in (json.loads(flags) if flags else [])
            results.append({"id": rid, "threat_id": tid, "status": status, "already_flagged": already,
                            "new_flags": add_flag(flags, FLAG) if status == "unavailable" else None})
        if i + 1 == trial and any(r["status"] == "error" for r in results):
            break
        if pause:
            time.sleep(pause)
    trial_report = results[:trial]
    aborted = any(r["status"] == "error" for r in trial_report)
    to_mark = [] if aborted else [r for r in results if r["status"] == "unavailable" and not r["already_flagged"]]
    report = {"db": db_path, "mode": "apply" if apply else "dry-run",
              "status": "aborted_after_trial" if aborted else "complete",
              "checked": len(results), "trial": trial_report, "to_mark": len(to_mark), "results": results}
    if apply and (to_mark or aborted):
        if to_mark:
            backup = os.path.join(os.path.dirname(db_path), f"threats_before_github_unavailable_{stamp}.bak")
            backup = backup_db(db_path, backup)
            conn = sqlite3.connect(db_path)
            ensure_columns(conn)  # record_flags on an older database (ALTER only, idempotent)
            conn.executemany("UPDATE threats SET record_flags = ? WHERE id = ?",
                             [(r["new_flags"], r["id"]) for r in to_mark])
            conn.commit()
            conn.close()
            report["backup"] = backup
        log_dir = log_dir or os.path.join(ROOT, "logs")
        os.makedirs(log_dir, exist_ok=True)
        report["log"] = os.path.join(log_dir, f"github_unavailable_{stamp}.json")
        with open(report["log"], "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=1)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Flag deleted GitHub repositories (dry run by default)")
    parser.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--trial", type=int, default=3)
    args = parser.parse_args(argv)
    load_dotenv(os.path.join(ROOT, "config", ".env.local"), override=False)
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("GITHUB_TOKEN missing - nothing done")
        return 1
    rep = mark(args.db, token, apply=args.apply, trial=args.trial)
    print(f"GITHUB UNAVAILABLE - {rep['mode'].upper()} - {rep['status']} - checked {rep['checked']}, "
          f"to mark {rep['to_mark']}")
    print("Trial: " + ", ".join(f"{r['threat_id']}={r['status']}" for r in rep["trial"]))
    for r in rep["results"]:
        if r["status"] != "available":
            print(f"  {r['threat_id']}: {r['status']}{' (already flagged)' if r.get('already_flagged') else ''}")
    if rep.get("backup"):
        print(f"Backup: {rep['backup']}")
    if rep.get("log"):
        print(f"Log: {rep['log']}")
    return 0


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _sys.exit(locked_main(main, "mark_github_unavailable_2026_12", only_with="--apply"))
