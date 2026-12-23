"""
Vague D1 part 4 - write weakness_class / ai_category (level 1 rules, no LLM)
on real rows, with method, confidence and reason (core.classification_rules).

Offline: reads only the database and the two tables in config/. Product /
vendor are filled by reload_product_2026_12.py, not here.

DRY-RUN BY DEFAULT: read-only (not even the schema); prints the counts per
class / category / method / confidence and N rows drawn at random (--sample,
--seed) for reading. --apply: backup (data/threats_before_classify_<ts>.bak),
then the 7 classification columns only, only where the classification is
empty (weakness_class AND ai_category NULL) and never on a manual
classification (weakness_method / ai_method 'manual') - idempotent; change log in logs/. Synthetic rows are never touched.

--refresh: after a change of the rules or tables, recompute the rows that
are already classified (never a manual one, never an empty one) and write
only the rows whose classification changes; the log keeps before/after.

--source NAME: only the rows of that source (a targeted refresh, e.g. the
EUVD rows classified before their CWE was loaded).

--only THREAT_ID (repeatable): limit the run to these rows (a change approved
row by row).

    python scripts/maintenance/classify_2026_12.py [--apply] [--sample 20] [--seed 20261212]
                                                   [--relevant-only] [--refresh] [--source EUVD] [--only ID ...]
                                                   [--product-log logs/product_reload_<ts>.json]
"""

import argparse
import json
import os
import random
import sqlite3
import sys
from collections import Counter
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db  # noqa: E402
from core.classification_rules import classify  # noqa: E402
from core.data_quality import ensure_columns  # noqa: E402

# Only an empty classification is written; a manual one is never overwritten.
EMPTY = ("weakness_class IS NULL AND ai_category IS NULL AND COALESCE(weakness_method, '') != 'manual' "
         "AND COALESCE(ai_method, '') != 'manual'")
# --refresh: rows already classified by the rules (never manual, never empty).
CLASSIFIED = ("weakness_class IS NOT NULL AND ai_category IS NOT NULL AND COALESCE(weakness_method, '') != 'manual' "
              "AND COALESCE(ai_method, '') != 'manual'")
COLUMNS = ("weakness_class", "weakness_method", "weakness_confidence", "ai_category", "ai_method",
           "ai_confidence", "classification_reason")


def run(db_path, apply=False, relevant_only=False, sample=20, seed=20261212, log_dir=None, refresh=False, source=None,
        only=None):
    ro = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    ro.row_factory = sqlite3.Row
    has_col = "weakness_class" in {r[1] for r in ro.execute("PRAGMA table_info(threats)")}
    guard = CLASSIFIED if refresh else EMPTY
    if refresh and not has_col:
        raise ValueError("--refresh needs classified rows")
    where = "COALESCE(is_synthetic, 0) = 0" + (" AND " + guard if has_col else "") \
        + (" AND ai_relevant = 1 AND duplicate_of IS NULL" if relevant_only else "") \
        + (" AND source = ?" if source else "") \
        + (f" AND threat_id IN ({','.join('?' * len(only))})" if only else "")
    args = ([source] if source else []) + list(only or [])
    rows = [dict(r) for r in ro.execute(f"SELECT * FROM threats WHERE {where} ORDER BY id", args)]
    ro.close()
    results = []
    for r in rows:
        c = classify(r)
        if refresh and all(r.get(k) == c[k] for k in COLUMNS):
            continue
        results.append({"id": r["id"], "threat_id": r["threat_id"], "source": r["source"],
                        "item_type": r.get("item_type"), "ai_relevant": r.get("ai_relevant"),
                        "title": (r.get("title") or "")[:120], "product": r.get("product"), **c,
                        **({"before": {k: r.get(k) for k in COLUMNS}} if refresh else {})})
    rel = [x for x in results if x["ai_relevant"] == 1]
    report = {"db": db_path, "mode": ("refresh-" if refresh else "") + ("apply" if apply else "dry-run"),
              "source": source, "only": list(only or []), "relevant_only": relevant_only,
              "selected": len(results), "examined": len(rows),
              "counts": {k: dict(Counter(x[k] for x in results).most_common())
                         for k in ("weakness_class", "weakness_method", "weakness_confidence",
                                   "ai_category", "ai_method", "ai_confidence")},
              "counts_ai_relevant": {k: dict(Counter(x[k] for x in rel).most_common())
                                     for k in ("weakness_class", "ai_category")},
              "sample_seed": seed}
    rnd = random.Random(seed)
    report["sample"] = rnd.sample(results, min(sample, len(results)))
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if apply and results:
        backup = os.path.join(os.path.dirname(os.path.abspath(db_path)), f"threats_before_classify_{stamp}.bak")
        backup = backup_db(db_path, backup)
        report["backup"] = backup
        conn = sqlite3.connect(db_path)
        ensure_columns(conn)
        conn.executemany(f"UPDATE threats SET {', '.join(c + ' = ?' for c in COLUMNS)} "
                         f"WHERE id = ? AND {guard}",
                         [tuple(x[c] for c in COLUMNS) + (x["id"],) for x in results])
        report["written"] = conn.total_changes
        conn.commit()
        conn.close()
    report["status"] = "applied" if apply else "dry-run"
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
        report["log"] = _unique(os.path.join(log_dir, f"classify_{stamp}.json"))
        with open(report["log"], "w", encoding="utf-8") as f:
            json.dump({**report, "results": results}, f, indent=1, ensure_ascii=False)
    return report


def _unique(path):
    """Never overwrite a log: two runs in the same second get _2, _3..."""
    base, n = path[:-len(".json")], 2
    while os.path.exists(path):
        path, n = f"{base}_{n}.json", n + 1
    return path


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--relevant-only", action="store_true")
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--source", help="only the rows of this source")
    ap.add_argument("--only", action="append", metavar="THREAT_ID", help="only this row (repeatable)")
    ap.add_argument("--sample", type=int, default=20)
    ap.add_argument("--seed", type=int, default=20261212)
    ap.add_argument("--product-log", help="product_reload log: show the product it found for the sampled rows")
    args = ap.parse_args()
    rep = run(args.db, apply=args.apply, relevant_only=args.relevant_only, sample=args.sample, seed=args.seed,
              log_dir=os.path.join(ROOT, "logs"), refresh=args.refresh,
              source=args.source, only=args.only)
    prod = {}
    if args.product_log:
        with open(args.product_log, encoding="utf-8") as f:
            prod = {r["threat_id"]: r for r in json.load(f).get("results", [])}
    print(f"CLASSIFY - {rep['mode'].upper()} - examined {rep['examined']}, selected {rep['selected']}, "
          f"written {rep.get('written', 0)}")
    for k, v in rep["counts"].items():
        print(f"  {k:20} {v}")
    print("  among AI-relevant rows:")
    for k, v in rep["counts_ai_relevant"].items():
        print(f"  {k:20} {v}")
    print(f"Sample ({len(rep['sample'])}, seed {rep['sample_seed']}):")
    for s in rep["sample"]:
        p = prod.get(s["threat_id"], {})
        product = s["product"] or (f"{p.get('vendor')} / {p.get('product')} ({p.get('product_source')})"
                                   if p.get("status") == "ok" else p.get("status", "-"))
        print(f"- {s['threat_id']} [{s['source']}/{s['item_type']}] rel={s['ai_relevant']} | {s['title']}")
        print(f"    W {s['weakness_class']} ({s['weakness_method']}, {s['weakness_confidence']})"
              f"  A {s['ai_category']} ({s['ai_method']}, {s['ai_confidence']})  P {product}")
        print(f"    {s['classification_reason']}")
    if rep.get("backup"):
        print(f"Backup: {rep['backup']}")
    print(f"Log: {rep.get('log')}")


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _rc = locked_main(main, "classify_2026_12", only_with="--apply")
    _sys.exit(EXIT_LOCKED if _rc == EXIT_LOCKED else 0)
