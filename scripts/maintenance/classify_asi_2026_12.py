"""
Agent category (OWASP Top 10 for Agentic Applications 2026) - write
asi_category / asi_method / asi_confidence / asi_reason on real rows
(core.agent_rules). Rules only, offline: reads the database and
config/agent_products.json.

DRY-RUN BY DEFAULT: read-only (not even the schema). Prints the number of
agent rows, the ASI distribution (all real rows and AI-relevant unique
rows) and N agent rows drawn at random, spread over the categories
(--sample, --seed). --apply: backup (data/threats_before_asi_<ts>.bak),
then the 4 ASI columns only, only where asi_category is empty and never on a
manual one (asi_method 'manual'); idempotent; change log in logs/.
Synthetic rows are never touched.
--refresh: after a change of the rules, recompute the rows already classified
by the rules (asi_category set, never a manual one) and select only those
whose ASI columns would change; the log keeps their values before.
--only THREAT_ID (repeatable): limit the run to these rows (a change approved
row by row).

    python scripts/maintenance/classify_asi_2026_12.py [--apply] [--refresh] [--only ID ...] [--sample 30] [--seed 20261213]
"""

import argparse
import json
import os
import random
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db  # noqa: E402
from core.agent_rules import ASI_COLUMNS, classify_asi  # noqa: E402
from core.data_quality import ensure_columns  # noqa: E402

EMPTY = "asi_category IS NULL AND COALESCE(asi_method, '') != 'manual'"
# --refresh: rows already classified by the rules (never manual, never empty).
CLASSIFIED = "asi_category IS NOT NULL AND COALESCE(asi_method, '') != 'manual'"


def _signal(reason):
    """What made the row an agent row: 'product' or the text signal kind."""
    why = reason.rsplit("agent: ", 1)[-1]
    return "product list" if why.startswith("agent product") else why.split(" in text")[0]


def stratified_sample(rows, n, seed):
    """n rows spread over the categories: round-robin, each category shuffled."""
    rnd = random.Random(seed)
    by = defaultdict(list)
    for r in rows:
        by[r["asi_category"]].append(r)
    for v in by.values():
        rnd.shuffle(v)
    cats, out = sorted(by), []
    while len(out) < min(n, len(rows)):
        for c in cats:
            if by[c] and len(out) < n:
                out.append(by[c].pop())
    return out


def run(db_path, apply=False, sample=30, seed=20261213, log_dir=None, refresh=False, only=None):
    ro = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    ro.row_factory = sqlite3.Row
    has_col = "asi_category" in {r[1] for r in ro.execute("PRAGMA table_info(threats)")}
    if refresh and not has_col:
        raise ValueError("--refresh needs classified rows")
    guard = CLASSIFIED if refresh else EMPTY
    where = "COALESCE(is_synthetic, 0) = 0" + (" AND " + guard if has_col else "")
    args = []
    if only:
        where += f" AND threat_id IN ({','.join('?' * len(only))})"
        args = list(only)
    rows = [dict(r) for r in ro.execute(f"SELECT * FROM threats WHERE {where} ORDER BY id", args)]
    ro.close()
    results = []
    for r in rows:
        c = classify_asi(r)
        if refresh and all(r.get(k) == c[k] for k in ASI_COLUMNS):
            continue
        results.append({"id": r["id"], "threat_id": r["threat_id"], "source": r["source"],
                        "ai_relevant": r.get("ai_relevant"), "unique": r.get("duplicate_of") is None,
                        "title": (r.get("title") or "")[:110], "product": r.get("product"),
                        "weakness_class": r.get("weakness_class"), "ai_category": r.get("ai_category"),
                        **c, **({"before": {k: r.get(k) for k in ASI_COLUMNS}} if refresh else {})})
    rel = [x for x in results if x["ai_relevant"] == 1 and x["unique"]]
    agent_rel = [x for x in rel if x["asi_category"] != "not_applicable"]
    report = {"db": db_path, "mode": ("apply" if apply else "dry-run") + (" refresh" if refresh else ""),
              "examined": len(rows), "only": list(only or []),
              "selected": len(results),
              "agent_rows": sum(1 for x in results if x["asi_category"] != "not_applicable"),
              "agent_rows_relevant_unique": len(agent_rel), "relevant_unique": len(rel),
              "counts": {k: dict(Counter(x[k] for x in results).most_common()) for k in ASI_COLUMNS[:3]},
              "counts_relevant_unique": {k: dict(Counter(x[k] for x in rel).most_common()) for k in ASI_COLUMNS[:3]},
              "agent_signal_relevant_unique": dict(Counter(_signal(x["asi_reason"]) for x in agent_rel).most_common()),
              "sample_seed": seed}
    report["sample"] = stratified_sample(agent_rel, sample, seed)
    if refresh:
        report["changes"] = [{k: x[k] for k in ("threat_id", "before", *ASI_COLUMNS)} for x in results]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if apply and results:
        backup = os.path.join(os.path.dirname(os.path.abspath(db_path)), f"threats_before_asi_{stamp}.bak")
        backup = backup_db(db_path, backup)
        report["backup"] = backup
        conn = sqlite3.connect(db_path)
        ensure_columns(conn)
        conn.executemany(f"UPDATE threats SET {', '.join(c + ' = ?' for c in ASI_COLUMNS)} "
                         f"WHERE id = ? AND {guard} AND COALESCE(is_synthetic, 0) = 0",
                         [tuple(x[c] for c in ASI_COLUMNS) + (x["id"],) for x in results])
        report["written"] = conn.total_changes
        conn.commit()
        conn.close()
    report["status"] = "applied" if apply else "dry-run"
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
        report["log"] = _unique(os.path.join(log_dir, f"asi_{stamp}.json"))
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
    ap.add_argument("--sample", type=int, default=30)
    ap.add_argument("--seed", type=int, default=20261213)
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--only", action="append", metavar="THREAT_ID")
    args = ap.parse_args()
    rep = run(args.db, apply=args.apply, sample=args.sample, seed=args.seed, log_dir=os.path.join(ROOT, "logs"),
              refresh=args.refresh, only=args.only)
    print(f"ASI - {rep['mode'].upper()} - examined {rep['examined']}, selected {rep['selected']}, "
          f"written {rep.get('written', 0)}")
    print(f"  agent rows: {rep['agent_rows']} (all real rows), {rep['agent_rows_relevant_unique']} "
          f"of {rep['relevant_unique']} AI-relevant unique rows")
    for k, v in rep["counts"].items():
        print(f"  {k:16} {v}")
    print("  among AI-relevant unique rows:")
    for k, v in rep["counts_relevant_unique"].items():
        print(f"  {k:16} {v}")
    print(f"  agent signal     {rep['agent_signal_relevant_unique']}")
    print(f"Sample ({len(rep['sample'])} agent rows, spread over the categories, seed {rep['sample_seed']}):")
    for s in rep["sample"]:
        print(f"- {s['threat_id']} [{s['source']}] P {s['product']} | {s['title']}")
        print(f"    {s['asi_category']} ({s['asi_method']}, {s['asi_confidence']})  "
              f"W {s['weakness_class']}  A {s['ai_category']}")
        print(f"    {s['asi_reason']}")
    if args.refresh:
        print(f"Rows whose ASI columns change ({len(rep['changes'])}):")
        for x in rep["changes"]:
            print(f"- {x['threat_id']}: {x['before']['asi_category']} ({x['before']['asi_method']}) -> "
                  f"{x['asi_category']} ({x['asi_method']}, {x['asi_confidence']})")
            print(f"    {x['asi_reason']}")
    if rep.get("backup"):
        print(f"Backup: {rep['backup']}")
    print(f"Log: {rep.get('log')}")


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _rc = locked_main(main, "classify_asi_2026_12", only_with="--apply")
    _sys.exit(EXIT_LOCKED if _rc == EXIT_LOCKED else 0)
