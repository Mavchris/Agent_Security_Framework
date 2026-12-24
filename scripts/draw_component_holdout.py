"""
Vague E step 5, held-out half: draw 20 NEW pairs (component, version,
vulnerability) at random for the verification of the component analysis.

    python scripts/draw_component_holdout.py            # prints the draw
    python scripts/draw_component_holdout.py --write    # writes tests/fixtures/component_verification_holdout.json

The draw never runs the matcher (core.component_match): it reads the
default view, the stored ranges and the cached OSV records, read-only.
Population: every vulnerability of the default view with an OSV range for a
PyPI, npm or Go package, except the 40 vulnerabilities of the first set.
Draw (seed 20261224): a vulnerability, then one of its packages, then one
version from that package's pool - every version named for the package in
any stored range or OSV version list, whatever the advisory (so a drawn
version can be in or out of the drawn vulnerability). The expected verdict
is written afterwards by reading the source records, never by running the
engine; the file is then sealed (its digest is checked by a test) and
measured once, and never used to correct the rules.
"""

import argparse
import json
import os
import random
import sqlite3
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core.views import default_view  # noqa: E402

SEED = 20261224
SIZE = 20
ECOSYSTEMS = ("PyPI", "npm", "Go")
FIRST_SET = os.path.join(ROOT, "tests", "fixtures", "component_verification_set.json")
OUT = os.path.join(ROOT, "tests", "fixtures", "component_verification_holdout.json")
OSV_CACHE = os.path.join(ROOT, "data", "range_cache", "osv.jsonl")


def osv_versions():
    """(ecosystem, name) -> versions listed by the cached OSV records."""
    out = {}
    if not os.path.exists(OSV_CACHE):
        return out
    with open(OSV_CACHE, encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line).get("record") or {}
            for a in rec.get("affected", []):
                p = a.get("package") or {}
                key = (p.get("ecosystem"), p.get("name"))
                out.setdefault(key, set()).update(v for v in a.get("versions", []) if v)
    return out


def draw(conn):
    with open(FIRST_SET, encoding="utf-8") as f:
        used = {c["vulnerability"] for c in json.load(f)["cases"]}
    view = default_view()
    groups = {r[0]: r[1] for r in conn.execute(
        f"SELECT COALESCE(canonical_id, threat_id), threat_id FROM threats WHERE {view.where} "
        "AND item_type = 'vulnerability'")}
    member_group = {r[0]: r[1] for r in conn.execute(
        "SELECT threat_id, COALESCE(canonical_id, threat_id) FROM threats WHERE COALESCE(is_synthetic, 0) = 0")}
    packages, pool = {}, {}
    marks = ",".join("?" * len(ECOSYSTEMS))
    for tid, eco, name, intro, fixed, last, exact in conn.execute(
            "SELECT threat_id, ecosystem, package_name, introduced, fixed, last_affected, exact_versions "
            f"FROM affected_ranges WHERE ecosystem IN ({marks}) AND package_name IS NOT NULL", ECOSYSTEMS):
        key = (eco, name)
        p = pool.setdefault(key, set())
        p.update(v for v in (intro, fixed, last) if v and v != "0")
        if exact:
            p.update(json.loads(exact))
        gid = member_group.get(tid)
        if gid in groups and gid not in used:
            packages.setdefault(gid, set()).add(key)
    for key, versions in osv_versions().items():
        if key in pool:
            pool[key].update(versions)
    rng = random.Random(SEED)
    population = sorted(packages)
    picked, cases = set(), []
    while len(cases) < SIZE:
        gid = rng.choice(population)
        if gid in picked:
            continue
        picked.add(gid)
        eco, name = rng.choice(sorted(packages[gid]))
        version = rng.choice(sorted(pool[(eco, name)]))
        cases.append({"id": f"H{len(cases) + 1:02d}", "component": {"ecosystem": eco, "name": name, "version": version},
                      "vulnerability": gid, "expected": None, "why": None})
    return {"population": len(population), "cases": cases}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    conn = sqlite3.connect(f"file:{os.path.join(ROOT, 'data', 'threats.db')}?mode=ro", uri=True)
    try:
        d = draw(conn)
    finally:
        conn.close()
    for c in d["cases"]:
        comp = c["component"]
        print(f"{c['id']} {comp['ecosystem']:<5} {comp['name']:<40} {comp['version']:<16} {c['vulnerability']}")
    print(f"population: {d['population']} vulnerabilities")
    if args.write:
        doc = {"about": "Vague E step 5, HELD-OUT half: 20 pairs drawn at random by scripts/draw_component_holdout.py "
                        f"(seed {SEED}), never used to correct the rules; expected verdicts read in the source records "
                        "(same reading rule as component_verification_set.json), not from the code. Sealed after the "
                        "maintainer's review, measured once.",
               "seed": SEED, "population": d["population"], "status": "to review by the maintainer",
               "cases": d["cases"]}
        with open(OUT, "w", encoding="utf-8", newline="\n") as f:
            json.dump(doc, f, ensure_ascii=False, indent=1)
            f.write("\n")
        print(f"written: {OUT}")


if __name__ == "__main__":
    main()
