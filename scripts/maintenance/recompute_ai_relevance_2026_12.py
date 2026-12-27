"""
Recompute ai_relevant for every existing row with the current rule
(core/relevance.py, Vague D1 part 3), and fill relevance_reason.

DRY-RUN BY DEFAULT: runs on a temporary copy and prints, per source, how
many rows go 0 -> 1, 1 -> 0 or stay - data/threats.db is not touched.
--apply: automatic backup (data/threats_before_relevance_<timestamp>.bak),
then the update, then a change log in logs/. Nothing is deleted: rows
that become not relevant are quarantined (ai_relevant = 0, hidden from the
catalog by default), never removed. Idempotent: a second run changes
nothing.

Usage (repo root):
    python scripts/maintenance/recompute_ai_relevance_2026_12.py            # dry run
    python scripts/maintenance/recompute_ai_relevance_2026_12.py --apply
"""

import argparse
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from collections import defaultdict
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db  # noqa: E402
from core.data_quality import ensure_columns  # noqa: E402
from core.relevance import assess_relevance, flag_identifier_only  # noqa: E402


def run(conn):
    """Recompute on an open connection. Returns (per_source, changes, marked): marked = the rows given
    the relevance_review marker now."""
    ensure_columns(conn)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute(
        "SELECT id, threat_id, source, title, description, title_translated, "
        "description_translated, detection_keywords, ai_relevant, relevance_reason, "
        "COALESCE(is_synthetic, 0) AS is_synthetic "
        "FROM threats")]
    per_source = defaultdict(lambda: {"rows": 0, "0->1": 0, "1->0": 0, "unchanged": 0,
                                      "relevant_after": 0})
    changes = []
    for r in rows:
        relevant, reason = assess_relevance(r)
        new = 1 if relevant else 0
        old = 1 if r["ai_relevant"] else 0
        stats = per_source[r["source"]]
        stats["rows"] += 1
        stats["relevant_after"] += new
        if old != new:
            stats[f"{old}->{new}"] += 1
            changes.append({"id": r["id"], "threat_id": r["threat_id"], "source": r["source"],
                            "old": old, "new": new, "reason": reason})
        else:
            stats["unchanged"] += 1
        if old != new or r["relevance_reason"] != reason:
            conn.execute("UPDATE threats SET ai_relevant = ?, relevance_reason = ? WHERE id = ?",
                         (new, reason, r["id"]))
    # relevant only through "LLM" in a file name, path or identifier: relevance_review (2026-12-27)
    marked = flag_identifier_only(conn)
    conn.commit()
    return dict(per_source), changes, marked


def recompute(db_path, apply=False, log_dir=None):
    if not os.path.exists(db_path):
        raise FileNotFoundError(db_path)
    report = {"db": db_path, "mode": "apply" if apply else "dry-run"}
    if apply:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup = os.path.join(os.path.dirname(db_path), f"threats_before_relevance_{stamp}.bak")
        backup = backup_db(db_path, backup)
        report["backup"] = backup
        target = db_path
    else:
        tmpdir = tempfile.mkdtemp()
        target = os.path.join(tmpdir, "threats_dry_run.db")
        target = backup_db(db_path, target)
    conn = sqlite3.connect(target)
    try:
        per_source, changes, marked = run(conn)
        reasons = dict(conn.execute(
            "SELECT CASE WHEN relevance_reason LIKE 'explicit AI term%' THEN 'explicit AI term' "
            "ELSE relevance_reason END, COUNT(*) FROM threats GROUP BY 1 ORDER BY 2 DESC").fetchall())
        total = conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
    finally:
        conn.close()
    report.update({
        "marked_relevance_review": marked,
        "rows": total,
        "rows_changed": len(changes),
        "per_source": per_source,
        "reasons_after": reasons,
        "relevant_after": sum(s["relevant_after"] for s in per_source.values()),
    })
    if apply:
        log_dir = log_dir or os.path.join(ROOT, "logs")
        os.makedirs(log_dir, exist_ok=True)
        log = os.path.join(log_dir, f"relevance_recompute_{datetime.now():%Y%m%d_%H%M%S}.json")
        with open(log, "w", encoding="utf-8") as f:
            json.dump({"report": report, "changes": changes}, f, ensure_ascii=False, indent=1)
        report["log"] = log
    else:
        shutil.rmtree(os.path.dirname(target), ignore_errors=True)
    report["changes"] = changes
    return report


def print_report(rep):
    print(f"AI RELEVANCE RECOMPUTE - {rep['mode'].upper()} - {rep['db']}")
    if rep["mode"] == "dry-run":
        print("(ran on a temporary copy - the database was NOT modified; use --apply to run it)\n")
    else:
        print(f"Backup: {rep['backup']}\nChange log: {rep['log']}\n")
    print(f"Marked relevance_review now (relevant only through 'LLM' in a file name, path or identifier): "
          f"{len(rep['marked_relevance_review'])}")
    print(f"{rep['rows']} rows, {rep['rows_changed']} change ai_relevant, none deleted. "
          f"Relevant after: {rep['relevant_after']}\n")
    print(f"  {'source':<14} {'rows':>6} {'0->1':>6} {'1->0':>6} {'same':>6} {'relevant after':>15}")
    for src, s in sorted(rep["per_source"].items(), key=lambda kv: -kv[1]["rows"]):
        print(f"  {src:<14} {s['rows']:>6} {s['0->1']:>6} {s['1->0']:>6} {s['unchanged']:>6} "
              f"{s['relevant_after']:>8} ({100 * s['relevant_after'] / s['rows']:.0f}%)")
    print("\nReasons after:")
    for reason, n in rep["reasons_after"].items():
        print(f"  {n:>5}  {reason}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Recompute ai_relevant (dry run by default)")
    parser.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    parser.add_argument("--apply", action="store_true", help="modify the database (after a backup)")
    parser.add_argument("--changes-out", help="write the per-row change list to this JSON file")
    args = parser.parse_args(argv)
    rep = recompute(args.db, apply=args.apply)
    if args.changes_out:
        with open(args.changes_out, "w", encoding="utf-8") as f:
            json.dump(rep["changes"], f, ensure_ascii=False, indent=1)
    print_report(rep)
    return 0


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _sys.exit(locked_main(main, "recompute_ai_relevance_2026_12", only_with="--apply"))
