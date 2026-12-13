"""
Fill the missing publication date of GitHub rows (Vague D1bis).

GitHub rows are repositories (threat_id "GH-<numeric repo id>"); their
publication date is the repository's creation date, read from
https://api.github.com/repositories/<id> -> created_at (the numeric id
follows renames and transfers; a deleted or private repo answers 404 and
keeps published_at NULL).

GITHUB_TOKEN from the environment or config/.env.local (git-ignored),
never printed or logged. Without it the unauthenticated quota (60/h) is
too small for 173 rows, so the script stops.

DRY-RUN BY DEFAULT: dates are fetched and a report is printed; the
database is not modified. --apply: automatic backup
(data/threats_before_github_dates_<ts>.bak), then only published_at (and
its precision, 'day') is written, only where it is NULL; change log in
logs/. Nothing deleted, no new column. Idempotent.

TRIAL FIRST: the first --trial rows (default 3) are fetched before the
others and recorded under "trial" in the report and the log; an error
there stops the run before the full pass and before any write. A 404 is
not an error (deleted repository).

Usage (repo root):
    python scripts/maintenance/backfill_github_dates_2026_12.py [--apply] [--limit N]
"""

import argparse
import json
import os
import re
import sqlite3
import sys
import time
from datetime import datetime

import requests
from dotenv import load_dotenv

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db  # noqa: E402
from core.data_quality import published_day  # noqa: E402

REPO_URL = "https://api.github.com/repositories/{}"
_GH_ID = re.compile(r"^GH-(\d+)$")


def github_headers(token):
    return {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "AgentSecurityFramework"}


def fetch_created_at(threat_id, headers, get=requests.get):
    """(raw created_at or None, status) for one GH-<id> row."""
    m = _GH_ID.match(threat_id or "")
    if not m:
        return None, "bad_id"
    r = get(REPO_URL.format(m.group(1)), headers=headers, timeout=20)
    if r.status_code in (404, 451):
        return None, f"http_{r.status_code}"
    r.raise_for_status()
    return r.json().get("created_at"), "ok"


def _fetch_row(rid, tid, headers, get):
    try:
        raw, status = fetch_created_at(tid, headers, get=get)
        day, precision = published_day(raw)
        return {"id": rid, "threat_id": tid, "raw": raw, "published_at": day,
                "published_precision": precision,
                "status": "filled" if day else (status if status != "ok" else "no_date")}
    except Exception as e:  # report, never stop the batch; the token is never in the message
        return {"id": rid, "threat_id": tid, "status": "error", "error": type(e).__name__}


def _write_log(report, log_dir, stamp):
    log_dir = log_dir or os.path.join(ROOT, "logs")
    os.makedirs(log_dir, exist_ok=True)
    log = os.path.join(log_dir, f"github_dates_{stamp}.json")
    with open(log, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    return log


def backfill(db_path, token, apply=False, limit=None, get=requests.get, pause=0.2, log_dir=None,
             trial=3):
    headers = github_headers(token)
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    rows = conn.execute("SELECT id, threat_id FROM threats WHERE source = 'GitHub' "
                        "AND published_at IS NULL ORDER BY id").fetchall()
    conn.close()
    if limit:
        rows = rows[:limit]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results = []
    for rid, tid in rows[:trial]:
        results.append(_fetch_row(rid, tid, headers, get))
        if pause:
            time.sleep(pause)
    trial_report = [dict(r) for r in results]
    if any(r["status"] == "error" for r in trial_report):
        report = {"db": db_path, "mode": "apply" if apply else "dry-run", "status": "aborted_after_trial",
                  "selected": len(rows), "trial": trial_report, "counts": {}, "results": []}
        report["log"] = _write_log(report, log_dir, stamp)
        return report
    for rid, tid in rows[trial:]:
        results.append(_fetch_row(rid, tid, headers, get))
        if pause:
            time.sleep(pause)

    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    report = {"db": db_path, "mode": "apply" if apply else "dry-run", "status": "complete",
              "selected": len(results), "trial": trial_report, "counts": counts, "results": results}
    filled = [r for r in results if r["status"] == "filled"]
    if apply and filled:
        backup = os.path.join(os.path.dirname(db_path), f"threats_before_github_dates_{stamp}.bak")
        backup = backup_db(db_path, backup)
        conn = sqlite3.connect(db_path)
        for r in filled:
            conn.execute("UPDATE threats SET published_at = ?, published_precision = ? "
                         "WHERE id = ? AND published_at IS NULL",
                         (r["published_at"], r["published_precision"], r["id"]))
        conn.commit()
        conn.close()
        report["backup"] = backup
        report["log"] = _write_log(report, log_dir, stamp)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Backfill GitHub repo creation dates (dry run by default)")
    parser.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--trial", type=int, default=3, help="rows fetched first (default 3)")
    args = parser.parse_args(argv)
    load_dotenv(os.path.join(ROOT, "config", ".env.local"), override=False)
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("GITHUB_TOKEN missing (environment or config/.env.local) - nothing done")
        return 1
    rep = backfill(args.db, token, apply=args.apply, limit=args.limit, trial=args.trial)
    print(f"GITHUB DATE BACKFILL - {rep['mode'].upper()} - {rep['db']}")
    print(f"Trial ({len(rep['trial'])} rows): " + ", ".join(
        f"{r['threat_id']}={r.get('published_at') or r['status']}" for r in rep["trial"]))
    if rep["status"] == "aborted_after_trial":
        print(f"ABORTED after the trial - nothing written. Log: {rep['log']}")
        return 1
    if rep.get("backup"):
        print(f"Backup: {rep['backup']}\nChange log: {rep['log']}")
    print(f"Selected {rep['selected']} GitHub rows without published_at: {rep['counts']}")
    for r in rep["results"]:
        if r["status"] != "filled":
            print(f"  ! {r['threat_id']}: {r['status']} {r.get('error', '')}")
    return 0


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _sys.exit(locked_main(main, "backfill_github_dates_2026_12", only_with="--apply"))
