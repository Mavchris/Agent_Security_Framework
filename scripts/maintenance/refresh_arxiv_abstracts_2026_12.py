"""
Reload ArXiv abstracts cut at 1000 characters at collection time
(Vague D1bis), so relevance is judged on the full text.

Rows: ArXiv rows whose stored description is exactly 1000 characters.
Abstracts are fetched from the ArXiv API by id (id_list, batches, 3 s
between requests as ArXiv asks). Same normalisation as the scraper
(whitespace collapsed). A fetched abstract must START WITH the stored
text, otherwise the row is not touched (reported as "mismatch").

TRIAL FIRST: the first --trial rows (default 3) are fetched alone and
written to the log under "trial"; an error, a missing abstract or a
mismatch there stops the run before the full pass and before any write.

DRY-RUN BY DEFAULT: nothing written. --apply: backup
(data/threats_before_arxiv_refresh_<ts>.bak), then `description` only
(capped at MAX_DESCRIPTION_CHARS), only where it is still 1000
characters; change log in logs/. Relevance is NOT recomputed here: run
scripts/maintenance/recompute_ai_relevance_2026_12.py afterwards.
Idempotent: refreshed rows are no longer 1000 characters.

Usage (repo root):
    python scripts/maintenance/refresh_arxiv_abstracts_2026_12.py [--apply] [--trial 3]
"""

import argparse
import json
import os
import sqlite3
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime

import requests

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db  # noqa: E402
from core.data_quality import MAX_DESCRIPTION_CHARS  # noqa: E402

OLD_LIMIT = 1000
API = "https://export.arxiv.org/api/query"
ATOM_NS = {"atom": "http://www.w3.org/2005/Atom"}
BATCH = 20


def fetch_abstracts(arxiv_ids, get=requests.get):
    """{arxiv id: abstract (whitespace collapsed)} for the ids ArXiv returns."""
    r = get(API, params={"id_list": ",".join(arxiv_ids), "max_results": len(arxiv_ids)},
            headers={"User-Agent": "AgentSecurityFramework (abstract refresh)"}, timeout=30)
    r.raise_for_status()
    out = {}
    for entry in ET.fromstring(r.content).findall("atom:entry", ATOM_NS):
        aid = entry.findtext("atom:id", default="", namespaces=ATOM_NS).strip().rsplit("/abs/", 1)[-1]
        summary = " ".join(entry.findtext("atom:summary", default="", namespaces=ATOM_NS).split())
        if aid and summary:
            out[aid] = summary
    return out


def _check(row, abstracts):
    rid, tid, old = row
    new = abstracts.get(tid[4:])
    if not new:
        return {"id": rid, "threat_id": tid, "status": "missing"}
    if not new.startswith(old.rstrip()):
        return {"id": rid, "threat_id": tid, "status": "mismatch", "old_start": old[:80], "new_start": new[:80]}
    new = new[:MAX_DESCRIPTION_CHARS]
    if len(new) <= len(old):
        return {"id": rid, "threat_id": tid, "status": "already_complete", "length": len(new)}
    return {"id": rid, "threat_id": tid, "status": "refreshed", "old_length": len(old),
            "new_length": len(new), "new": new}


def refresh(db_path, apply=False, trial=3, get=requests.get, pause=3.0, log_dir=None):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    rows = conn.execute("SELECT id, threat_id, description FROM threats WHERE source = 'ArXiv' "
                        "AND length(description) = ? AND threat_id LIKE 'ARX-%' ORDER BY id",
                        (OLD_LIMIT,)).fetchall()
    conn.close()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results, status = [], "complete"
    trial_rows = rows[:trial]
    try:
        abstracts = fetch_abstracts([r[1][4:] for r in trial_rows], get=get) if trial_rows else {}
        results += [_check(r, abstracts) for r in trial_rows]
    except Exception as e:
        results += [{"id": r[0], "threat_id": r[1], "status": "error", "error": type(e).__name__} for r in trial_rows]
    trial_report = [{k: v for k, v in r.items() if k != "new"} for r in results]
    if any(r["status"] not in ("refreshed", "already_complete") for r in results):
        status = "aborted_after_trial"
    else:
        rest = rows[trial:]
        for i in range(0, len(rest), BATCH):
            batch = rest[i:i + BATCH]
            if pause:
                time.sleep(pause)
            try:
                abstracts = fetch_abstracts([r[1][4:] for r in batch], get=get)
                results += [_check(r, abstracts) for r in batch]
            except Exception as e:
                results += [{"id": r[0], "threat_id": r[1], "status": "error", "error": type(e).__name__}
                            for r in batch]
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    report = {"db": db_path, "mode": "apply" if apply else "dry-run", "status": status, "selected": len(rows),
              "trial": trial_report, "counts": counts,
              "results": [{k: v for k, v in r.items() if k != "new"} for r in results]}
    refreshed = [r for r in results if r["status"] == "refreshed"]
    if apply and refreshed and status == "complete":
        backup = os.path.join(os.path.dirname(db_path), f"threats_before_arxiv_refresh_{stamp}.bak")
        backup = backup_db(db_path, backup)
        conn = sqlite3.connect(db_path)
        conn.executemany("UPDATE threats SET description = ? WHERE id = ? AND length(description) = ?",
                         [(r["new"], r["id"], OLD_LIMIT) for r in refreshed])
        conn.commit()
        conn.close()
        report["backup"] = backup
    if apply or status != "complete":
        log_dir = log_dir or os.path.join(ROOT, "logs")
        os.makedirs(log_dir, exist_ok=True)
        report["log"] = os.path.join(log_dir, f"arxiv_refresh_{stamp}.json")
        with open(report["log"], "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=1)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Reload truncated ArXiv abstracts (dry run by default)")
    parser.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--trial", type=int, default=3)
    args = parser.parse_args(argv)
    rep = refresh(args.db, apply=args.apply, trial=args.trial)
    print(f"ARXIV ABSTRACT REFRESH - {rep['mode'].upper()} - {rep['status']} - selected {rep['selected']}")
    print("Trial: " + ", ".join(f"{r['threat_id']}={r['status']}" for r in rep["trial"]))
    print(f"Counts: {rep['counts']}")
    for r in rep["results"]:
        if r["status"] not in ("refreshed",):
            print(f"  ! {r['threat_id']}: {r['status']} {r.get('error', '')}")
    if rep.get("backup"):
        print(f"Backup: {rep['backup']}")
    if rep.get("log"):
        print(f"Log: {rep['log']}")
    return 0 if rep["status"] == "complete" else 1


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _sys.exit(locked_main(main, "refresh_arxiv_abstracts_2026_12", only_with="--apply"))
