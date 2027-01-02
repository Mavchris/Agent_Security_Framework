"""
Load the EUVD records missing from the database (2026-12-24): the new
search terms and the 2023 window (scrapers/euvd_scraper.py), through the
pipeline itself (pipeline.process.run_pipeline, only EUVD), so the rows are
enriched, classified and linked exactly as at collection time - duplicate
groups included, with the classification a group shows
(core.group_classification).

    python scripts/maintenance/load_euvd_2026_12.py            # dry run: on a copy, prints the view before / after
    python scripts/maintenance/load_euvd_2026_12.py --apply    # writes data/threats.db

The EUVD records are fetched once; then the pipeline stores them in three
passes: a trial on a small sample (read back in the log), the full set,
then the full set again, which must insert nothing (rows held back because
their enrichment failed are retried there, and counted). --apply, under the
write lock: backup through core/db_backup.py first, quick_check at the end,
JSON report in logs/.
"""

import argparse
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core import stats  # noqa: E402
from core.db_backup import backup_db  # noqa: E402
from core.views import default_view  # noqa: E402
from core.write_lock import locked_main  # noqa: E402

DEFAULT_DB = os.path.join(ROOT, "data", "threats.db")
TRIAL = 20


def view_counts(db):
    conn = stats.connect_ro(db)
    try:
        tiles = stats.overview(conn, default_view())["tiles"]
        return {k: tiles[k] for k in ("total", "vulnerabilities", "vulnerabilities_ai_specific",
                                      "vulnerabilities_ai_unclassified", "vulnerabilities_kev", "distinct_products")}
    finally:
        conn.close()


def store(db, records, enrich_max_calls, enrich_get=None):
    """One pipeline pass (only EUVD) whose scraper returns `records`."""
    from pipeline.process import run_pipeline
    with patch("scrapers.euvd_scraper.EUVDScraper.fetch_vulnerabilities", return_value=list(records)):
        r = run_pipeline(only=["EUVD"], db_path=db, enrich_max_calls=enrich_max_calls, enrich_get=enrich_get,
                         trigger="manual")
    return {k: r[k] for k in ("inserted", "updated", "withheld", "failed_sources")}


def read_back(db, ids):
    conn = sqlite3.connect(f"file:{os.path.abspath(db)}?mode=ro", uri=True)
    try:
        marks = ",".join("?" * len(ids))
        return [dict(zip(("threat_id", "canonical_id", "duplicate_of", "weakness_class", "ai_category",
                          "ai_method", "ai_origin", "asi_category", "ai_relevant"), r))
                for r in conn.execute(
                    "SELECT threat_id, canonical_id, duplicate_of, weakness_class, ai_category, ai_method, "
                    f"ai_origin, asi_category, ai_relevant FROM threats WHERE threat_id IN ({marks})", ids)]
    finally:
        conn.close()


def run(db, apply, enrich_max_calls=4000, records=None, log_dir=None, enrich_get=None):
    tmp = None if apply else tempfile.mkdtemp(prefix="asif_euvd_dry_")
    try:
        return _run(db, apply, tmp, enrich_max_calls, records, log_dir, enrich_get)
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


def _run(db, apply, tmp, enrich_max_calls=4000, records=None, log_dir=None, enrich_get=None):
    report = {"started": datetime.now().isoformat(timespec="seconds"), "apply": apply, "db": db}
    work = db
    if not apply:
        work = backup_db(db, os.path.join(tmp, "threats.db"))
        report["dry_run_copy"] = work + " (removed after the run)"
    else:
        report["backup"] = backup_db(db, os.path.join(os.path.dirname(os.path.abspath(db)),
                                                      f"threats_before_euvd_{datetime.now():%Y%m%d_%H%M%S}.bak"))
    report["view_before"] = view_counts(work)
    if records is None:
        from scrapers.euvd_scraper import EUVDScraper
        s = EUVDScraper()
        records = s.fetch_vulnerabilities()
        report["queries"] = s.query_stats
    conn = sqlite3.connect(f"file:{os.path.abspath(work)}?mode=ro", uri=True)
    try:
        known = {r[0] for r in conn.execute("SELECT threat_id FROM threats")}
    finally:
        conn.close()
    new = [r for r in records if r["threat_id"] not in known]
    report["fetched"], report["new"] = len(records), len(new)
    sample = new[:TRIAL]
    report["trial"] = {"result": store(work, sample, enrich_max_calls, enrich_get)}
    report["trial"]["rows"] = read_back(work, [r["threat_id"] for r in sample]) if sample else []
    report["full"] = store(work, records, enrich_max_calls, enrich_get)
    report["second_pass"] = store(work, records, enrich_max_calls, enrich_get)
    conn = sqlite3.connect(work)
    try:
        report["integrity_check"] = conn.execute("PRAGMA quick_check").fetchone()[0]
    finally:
        conn.close()
    report["view_after"] = view_counts(work)
    report["finished"] = datetime.now().isoformat(timespec="seconds")
    log_dir = log_dir or os.path.join(ROOT, "logs")
    os.makedirs(log_dir, exist_ok=True)
    path = os.path.join(log_dir, f"euvd_load_{'apply' if apply else 'dryrun'}_{datetime.now():%Y%m%d_%H%M%S}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1, ensure_ascii=False)
    report["log"] = path
    return report


def main() -> int:
    p = argparse.ArgumentParser(description="Load the missing EUVD records (dry run by default)")
    p.add_argument("--db", default=DEFAULT_DB)
    p.add_argument("--apply", action="store_true")
    p.add_argument("--enrich-max-calls", type=int, default=4000)
    a = p.parse_args()
    r = run(a.db, a.apply, a.enrich_max_calls)
    print(f"fetched {r['fetched']}, new {r['new']}")
    print(f"trial ({len(r['trial']['rows'])} rows read back): {r['trial']['result']}")
    print(f"full: {r['full']}\nsecond pass: {r['second_pass']}\nintegrity: {r['integrity_check']}")
    for k in r["view_before"]:
        print(f"  {k:<34} {r['view_before'][k]:>6} -> {r['view_after'][k]:>6}")
    print(f"log: {r['log']}")
    ok = r["integrity_check"] == "ok" and r["second_pass"]["inserted"] <= r["full"]["withheld"]
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(locked_main(main, "load_euvd", only_with="--apply"))
