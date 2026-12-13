"""
EUVD rows stored without their CVE alias: read the aliases again from the
EUVD record (https://euvdservices.enisa.europa.eu/api/enisaid?id=<EUVD id>),
then link the duplicates the normal way (core.data_quality.canonical_id and
link_duplicates, the same functions as the pipeline). Rows are linked,
never deleted.

Selected: real EUVD rows whose cve_aliases is empty (NULL or []), or only
the rows given with --ids. Network: one call per row, paced, at most --max
calls; the raw answers are logged.

DRY-RUN BY DEFAULT: no write; the linking is simulated on an in-memory copy
of the database and every duplicate_of that would change is reported.
--apply: backup (data/threats_before_euvd_aliases_<ts>.bak), then
cve_aliases and canonical_id of the selected rows, then link_duplicates;
change log in logs/. Idempotent: a second pass selects nothing new.

    python scripts/maintenance/reload_euvd_aliases_2026_12.py [--ids EUVD-2026-52406 ...] [--max 100] [--apply]
"""

import argparse
import json
import os
import sqlite3
import sys
import time
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db  # noqa: E402
from core.data_quality import canonical_id, ensure_columns, link_duplicates, parse_aliases  # noqa: E402

API = "https://euvdservices.enisa.europa.eu/api/enisaid"
EMPTY = "(cve_aliases IS NULL OR cve_aliases IN ('', '[]'))"


def fetch_aliases(euvd_id, get):
    """-> (aliases list, status). status: ok / none / error: <...>."""
    try:
        r = get(API, params={"id": euvd_id}, timeout=30)
        if r.status_code != 200:
            return [], f"error: HTTP {r.status_code}"
        aliases = parse_aliases((r.json() or {}).get("aliases") or "")
        return aliases, "ok" if aliases else "none"
    except Exception as e:  # network / JSON: reported, the row is left as is
        return [], f"error: {type(e).__name__}"


def _duplicate_changes(conn, updates):
    """Apply updates and link_duplicates on conn; -> list of duplicate_of changes."""
    before = dict(conn.execute("SELECT id, duplicate_of FROM threats").fetchall())
    conn.executemany("UPDATE threats SET cve_aliases = ?, canonical_id = ? WHERE id = ?",
                     [(json.dumps(u["aliases"]), u["canonical_id"], u["id"]) for u in updates])
    stats = link_duplicates(conn)
    after = dict(conn.execute("SELECT id, duplicate_of FROM threats").fetchall())
    tid = dict(conn.execute("SELECT id, threat_id FROM threats").fetchall())
    changes = [{"threat_id": tid[i], "duplicate_of": (tid.get(before[i]), tid.get(after[i]))}
               for i in after if before.get(i) != after[i]]
    return changes, stats


def run(db_path, apply=False, ids=None, max_calls=100, get=None, pause=0.7, log_dir=None, sleep=time.sleep):
    if get is None:
        import requests
        get = requests.get
    ro = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    where = "source = 'EUVD' AND COALESCE(is_synthetic, 0) = 0 AND " + EMPTY
    args = []
    if ids:
        where += f" AND threat_id IN ({','.join('?' * len(ids))})"
        args = list(ids)
    rows = ro.execute(f"SELECT id, threat_id, title FROM threats WHERE {where} ORDER BY id", args).fetchall()
    found = {r[1] for r in rows}
    missing = [i for i in (ids or []) if i not in found]
    results, updates, calls = [], [], 0
    for rid, tid, title in rows:
        if calls >= max_calls:
            results.append({"threat_id": tid, "status": "budget"})
            continue
        euvd = tid if tid.startswith("EUVD-") else tid.split(":")[0]
        if calls:
            sleep(pause)
        aliases, status = fetch_aliases(euvd, get)
        calls += 1
        cid = canonical_id(tid, aliases, title) if aliases else None
        results.append({"threat_id": tid, "status": status, "aliases": aliases, "canonical_id": cid})
        if aliases:
            updates.append({"id": rid, "aliases": aliases, "canonical_id": cid})
    # Simulate on an in-memory copy (dry-run) or write (apply).
    mem = sqlite3.connect(":memory:")
    ro.backup(mem)
    ro.close()
    changes, stats = _duplicate_changes(mem, updates)
    mem.close()
    report = {"db": db_path, "mode": "apply" if apply else "dry-run", "selected": len(rows), "calls": calls,
              "missing_ids": missing, "with_alias": len(updates),
              "status": {s: sum(1 for r in results if r["status"].split(":")[0] == s)
                         for s in ("ok", "none", "error", "budget")},
              "duplicate_of_changes": changes, "link_stats": stats}
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if apply and updates:
        backup = os.path.join(os.path.dirname(os.path.abspath(db_path)), f"threats_before_euvd_aliases_{stamp}.bak")
        backup = backup_db(db_path, backup)
        report["backup"] = backup
        conn = sqlite3.connect(db_path)
        ensure_columns(conn)
        changes, stats = _duplicate_changes(conn, updates)
        conn.commit()
        conn.close()
        report["duplicate_of_changes"], report["link_stats"] = changes, stats
        report["written"] = len(updates)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
        path, n = os.path.join(log_dir, f"euvd_aliases_{stamp}.json"), 2
        while os.path.exists(path):
            path, n = os.path.join(log_dir, f"euvd_aliases_{stamp}_{n}.json"), n + 1
        report["log"] = path
        with open(path, "w", encoding="utf-8") as f:
            json.dump({**report, "results": results}, f, indent=1, ensure_ascii=False)
    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    ap.add_argument("--ids", nargs="*")
    ap.add_argument("--max", type=int, default=100)
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    rep = run(args.db, apply=args.apply, ids=args.ids, max_calls=args.max, log_dir=os.path.join(ROOT, "logs"))
    if rep["missing_ids"]:
        print(f"Not selected (unknown id, not EUVD, or alias already stored): {rep['missing_ids']}")
    print(f"EUVD ALIASES - {rep['mode'].upper()} - selected {rep['selected']}, calls {rep['calls']}, "
          f"with alias {rep['with_alias']}, status {rep['status']}, written {rep.get('written', 0)}")
    print(f"  duplicate_of changes ({len(rep['duplicate_of_changes'])}):")
    for c in rep["duplicate_of_changes"]:
        print(f"    {c['threat_id']}: {c['duplicate_of'][0]} -> {c['duplicate_of'][1]}")
    if rep.get("backup"):
        print(f"Backup: {rep['backup']}")
    print(f"Log: {rep.get('log')}")


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _rc = locked_main(main, "reload_euvd_aliases_2026_12", only_with="--apply")
    _sys.exit(EXIT_LOCKED if _rc == EXIT_LOCKED else 0)
