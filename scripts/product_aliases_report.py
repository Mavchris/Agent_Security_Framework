"""
What config/product_aliases.json changes in the product figures (read only).

The aliases are a display normalisation: the database keeps the raw product
name. This report, on the vulnerabilities of the default view (the scope of
the "produits distincts" tile and of /v1/products), lists for each group the
raw names it joins with their ecosystem, vendor, source and row count, and
gives the number of distinct products before and after. It also lists:
- group members found nowhere in the data (a typo, or a name gone);
- raw names in two groups (refused);
- candidates no group and no 'not_grouped' entry decides: same name once the
  ecosystem prefix, the case and '_' / spaces are set aside;
- names split by vendor ('split_by_vendor'), with the rows of each vendor;
- raw names given with several vendors that no decision covers (neither
  'split_by_vendor' nor 'same_product_vendors').

    python scripts/product_aliases_report.py [--db data/threats.db]
"""

import argparse
import collections
import html
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import stats  # noqa: E402
from core.product_aliases import ECOSYSTEM, Products, ecosystem, member_index, read_aliases  # noqa: E402,F401
from core.views import default_view  # noqa: E402

load_aliases = read_aliases


def candidate_key(raw):
    n = ECOSYSTEM.sub("", html.unescape(raw).strip().lower())
    n = re.sub(r"^github\.com/", "", n)
    return re.sub(r"[_\s]+", "-", n)


def report(conn, aliases):
    prods = Products(aliases)
    idx = prods.idx
    w = default_view().where
    rows = [dict(r) for r in conn.execute(
        f"SELECT product, vendor, product_source, source, COUNT(*) AS n FROM threats WHERE {w} "
        "AND item_type = 'vulnerability' AND product IS NOT NULL "
        "GROUP BY product, vendor, product_source, source")]
    before = {r["product"].lower() for r in rows}
    after = {prods.key(r["product"], r["vendor"]) for r in rows}
    split = collections.defaultdict(list)
    vendors = collections.defaultdict(set)
    for r in rows:
        n = r["product"].lower()
        if n in prods.split:
            split[n].append(dict(r, key=prods.key(r["product"], r["vendor"])))
        vendors[n].add((r["vendor"] or "").strip().lower())
    decided_vendors = prods.split | set(aliases.get("same_product_vendors", {}))
    multi_vendor = sorted(n for n, v in vendors.items() if len(v) > 1)
    undecided_vendors = [n for n in multi_vendor if n not in decided_vendors]
    groups = collections.defaultdict(list)
    for r in rows:
        g = idx.get(r["product"].lower())
        if g:
            groups[g].append(r)
    missing = sorted(m for m in idx if m not in before)
    decided = set(idx) | set(aliases.get("not_grouped", {}))
    by_key = collections.defaultdict(set)
    for n in before:
        by_key[candidate_key(n)].add(n)
    open_candidates = {k: sorted(v) for k, v in by_key.items()
                       if len(v) > 1 and not v <= decided and not any(x in aliases.get("not_grouped", {}) for x in v)
                       and len({idx.get(x, x) for x in v}) > 1}
    return {"distinct_before": len(before), "distinct_after": len(after), "groups": groups,
            "missing_members": missing, "open_candidates": open_candidates,
            "rows_in_groups": sum(r["n"] for g in groups.values() for r in g),
            "split": split, "multi_vendor": multi_vendor, "undecided_vendors": undecided_vendors,
            "stale_vendor_decisions": sorted(n for n in decided_vendors if n not in multi_vendor)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    args = ap.parse_args(argv)
    aliases = load_aliases()
    conn = stats.connect_ro(args.db)
    try:
        rep = report(conn, aliases)
    finally:
        conn.close()
    print(f"Distinct products (vulnerabilities, default view): {rep['distinct_before']} before, "
          f"{rep['distinct_after']} after ({rep['distinct_before'] - rep['distinct_after']} fewer)")
    print(f"Groups found in the data: {len(rep['groups'])} of {len(aliases['groups'])}, "
          f"{rep['rows_in_groups']} vulnerabilities\n")
    for g in sorted(rep["groups"], key=lambda k: -sum(r["n"] for r in rep["groups"][k])):
        rs = rep["groups"][g]
        print(f"== {g}  ({sum(r['n'] for r in rs)} vulnerabilities)")
        for r in sorted(rs, key=lambda r: (r["product"].lower(), str(r["vendor"]), r["source"])):
            eco = ecosystem(r["product"]) or "-"
            print(f"   {r['product']!r:60} ecosystem={eco:5} vendor={r['vendor']!s:16} "
                  f"{r['product_source']:8} {r['source']:5} {r['n']}")
        print(f"   why: {aliases['groups'][g]['why']}")
    print("\nMembers found nowhere in the data:", rep["missing_members"] or "none")
    print("Candidates left undecided:", rep["open_candidates"] or "none")
    print("\nSplit by vendor:")
    for n in sorted(rep["split"]):
        print(f"== {n}: {aliases['split_by_vendor'][n]}")
        for r in sorted(rep["split"][n], key=lambda r: r["key"]):
            print(f"   -> {r['key']!r:45} raw={r['product']!r} vendor={r['vendor']!s} {r['product_source']} "
                  f"{r['source']} {r['n']}")
    print(f"\nRaw names given with several vendors: {len(rep['multi_vendor'])} "
          f"({len(aliases.get('split_by_vendor', {}))} split, the others one product)")
    for n in rep["multi_vendor"]:
        why = aliases.get("split_by_vendor", {}).get(n) or aliases.get("same_product_vendors", {}).get(n)
        print(f"   {'SPLIT' if n in aliases.get('split_by_vendor', {}) else 'one  '} {n}: {why}")
    print("Names with several vendors left undecided:", rep["undecided_vendors"] or "none")
    print("Vendor decisions about names no longer shared:", rep["stale_vendor_decisions"] or "none")
    print("Not grouped, on purpose:")
    for k, v in aliases.get("not_grouped", {}).items():
        print(f"   {k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
