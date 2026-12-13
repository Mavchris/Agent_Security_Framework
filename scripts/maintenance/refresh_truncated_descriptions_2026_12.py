"""
Reload NVD descriptions that were cut at 1000 characters at collection
time (Vague D1 part 3), so AI relevance is judged on the full text.

Which rows (default): NVD rows whose stored description is exactly 1000
characters AND does not contain the NVD search keyword that found them
(detection_keywords[1]) - i.e. the matching sentence was cut off. These
are the rows whose relevance was decided on incomplete text. --all-truncated
takes every NVD row stored at exactly 1000 characters instead.

DRY-RUN BY DEFAULT: the full descriptions are fetched from the NVD API
(cveId lookup; NVD_API_KEY from the environment or config/.env.local) and
a before/after report is printed - the database is NOT modified.
--apply: automatic backup (data/threats_before_desc_refresh_<ts>.bak),
update of `description` only (capped at MAX_DESCRIPTION_CHARS), change log
in logs/. Nothing deleted. Idempotent: refreshed rows are no longer
exactly 1000 characters, so a second run selects nothing.

Usage (repo root):
    python scripts/maintenance/refresh_truncated_descriptions_2026_12.py
    python scripts/maintenance/refresh_truncated_descriptions_2026_12.py --apply
"""

import argparse
import json
import os
import re
import sqlite3
import sys
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db  # noqa: E402
from core.data_quality import MAX_DESCRIPTION_CHARS  # noqa: E402
from core.relevance import assess_relevance  # noqa: E402

OLD_LIMIT = 1000
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def select_rows(conn, all_truncated=False):
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute(
        "SELECT id, threat_id, source, title, description, detection_keywords, ai_relevant "
        "FROM threats WHERE source = 'NVD' AND length(description) = ?", (OLD_LIMIT,))]
    if all_truncated:
        return rows
    picked = []
    for r in rows:
        try:
            keywords = json.loads(r["detection_keywords"] or "[]")
        except ValueError:
            keywords = []
        kw = keywords[1] if len(keywords) > 1 else None
        if kw and kw.lower() not in r["description"].lower():
            picked.append(r)
    return picked


def refresh(db_path, apply=False, all_truncated=False, scraper=None, log_dir=None):
    if scraper is None:
        from scrapers.nvd_scraper import NVDScraper
        scraper = NVDScraper(state_file=os.devnull)
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    rows = select_rows(conn, all_truncated)
    conn.close()

    results = []
    for r in rows:
        cve = _CVE_RE.search(r["threat_id"])
        entry = {"id": r["id"], "threat_id": r["threat_id"], "before_len": len(r["description"]),
                 "relevant_before": assess_relevance(r)[0]}
        try:
            full = scraper.fetch_cve_description(cve.group(0)) if cve else None
        except Exception as e:  # report, never crash the batch
            entry.update({"status": "error", "error": f"{type(e).__name__}: {e}"})
            results.append(entry)
            continue
        if not full or len(full) <= len(r["description"]):
            entry.update({"status": "unchanged", "after_len": len(full or "")})
            results.append(entry)
            continue
        new = full[:MAX_DESCRIPTION_CHARS]
        after = dict(r, description=new)
        relevant_after, reason_after = assess_relevance(after)
        entry.update({"status": "refreshed", "after_len": len(new), "new_description": new,
                      "relevant_after": relevant_after, "reason_after": reason_after})
        results.append(entry)

    report = {"db": db_path, "mode": "apply" if apply else "dry-run", "selected": len(rows),
              "refreshed": sum(e["status"] == "refreshed" for e in results),
              "unchanged": sum(e["status"] == "unchanged" for e in results),
              "errors": sum(e["status"] == "error" for e in results),
              "requests": scraper.request_count, "results": results}
    if apply and report["refreshed"]:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup = os.path.join(os.path.dirname(db_path), f"threats_before_desc_refresh_{stamp}.bak")
        backup = backup_db(db_path, backup)
        conn = sqlite3.connect(db_path)
        for e in results:
            if e["status"] == "refreshed":
                conn.execute("UPDATE threats SET description = ? WHERE id = ? AND length(description) = ?",
                             (e["new_description"], e["id"], OLD_LIMIT))
        conn.commit()
        conn.close()
        log_dir = log_dir or os.path.join(ROOT, "logs")
        os.makedirs(log_dir, exist_ok=True)
        log = os.path.join(log_dir, f"desc_refresh_{stamp}.json")
        with open(log, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=1)
        report.update({"backup": backup, "log": log})
    return report


def print_report(rep):
    print(f"NVD DESCRIPTION REFRESH - {rep['mode'].upper()} - {rep['db']}")
    if rep["mode"] == "dry-run":
        print("(full texts fetched from NVD; the database was NOT modified - use --apply)\n")
    elif rep.get("backup"):
        print(f"Backup: {rep['backup']}\nChange log: {rep['log']}\n")
    print(f"Selected {rep['selected']} truncated rows: {rep['refreshed']} refreshed, "
          f"{rep['unchanged']} unchanged, {rep['errors']} errors ({rep['requests']} API requests)\n")
    flips = [e for e in rep["results"] if e["status"] == "refreshed" and e["relevant_before"] != e["relevant_after"]]
    print(f"Relevance would change for {len(flips)} of them once re-evaluated:")
    for e in rep["results"]:
        if e["status"] != "refreshed":
            print(f"  {e['threat_id']:<22} {e['status']} {e.get('error', '')}")
            continue
        flag = " <- changes" if e["relevant_before"] != e["relevant_after"] else ""
        print(f"  {e['threat_id']:<22} {e['before_len']:>5} -> {e['after_len']:>5} chars | "
              f"relevant {int(e['relevant_before'])} -> {int(e['relevant_after'])} | {e['reason_after']}{flag}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Reload truncated NVD descriptions (dry run by default)")
    parser.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--all-truncated", action="store_true",
                        help="every NVD row stored at exactly 1000 chars, not only those missing their keyword")
    args = parser.parse_args(argv)
    print_report(refresh(args.db, apply=args.apply, all_truncated=args.all_truncated))
    return 0


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _sys.exit(locked_main(main, "refresh_truncated_descriptions_2026_12", only_with="--apply"))
