"""
Vague E step 5: measure the component analysis on the verification set
(tests/fixtures/component_verification_set.json, 40 pairs whose expected
verdict was read in the source records).

    python scripts/measure_component_verification.py            # prints the table, writes logs/component_verification_<ts>.json

Read only (the database is opened read-only, no network). Counts what
matters: a false "affected" (expected not_affected / to_verify /
not_reported, got affected) and a false "not affected" (expected affected /
to_verify, got not_affected or nothing) are errors; a "to_verify" where a
firm answer was expected is a loss of precision, counted apart.
"""

import argparse
import json
import os
import sqlite3
import sys
from collections import Counter
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import component_match as M  # noqa: E402
from core.inventory import _component, manual  # noqa: E402

SET = os.path.join(ROOT, "tests", "fixtures", "component_verification_set.json")
# held-out half (scripts/draw_component_holdout.py): measured ONCE, after the maintainer's review,
# never used to correct the rules
HOLDOUT = os.path.join(ROOT, "tests", "fixtures", "component_verification_holdout.json")
HOLDOUT_LOG_PREFIX = "component_holdout_"
DEFAULT_DB = os.path.join(ROOT, "data", "threats.db")


def component_of(spec: dict) -> dict:
    if spec.get("version_spec"):
        return _component(spec["name"], spec.get("ecosystem"), None, "range", spec["version_spec"], "verification")
    if not spec.get("ecosystem"):
        return manual(spec["name"], spec.get("version"), cpe=spec.get("cpe"))
    v = spec.get("version")
    return _component(spec["name"], spec["ecosystem"], v, "exact" if v else "unknown", v, "verification")


DANGEROUS = ("false_affected", "false_not_affected")


def classify(expected: str, got: str) -> str:
    if expected == got:
        return "ok"
    if got == "affected":
        return "false_affected"
    if got in ("not_affected", "not_reported") and expected in ("affected", "to_verify"):
        return "false_not_affected"
    if got == "to_verify":
        return "to_verify_instead_of_firm"
    return "other_mismatch"


def measure(conn, cases, identity=None) -> dict:
    identity = identity if identity is not None else M.load_identity()
    ranges = M.load_ranges(conn)
    rows = []
    for case in cases:
        comp = component_of(case["component"])
        res = M.evaluate(conn, [comp], identity=identity, ranges=ranges)["components"][0]
        found = next((f for f in res["findings"] if f["vulnerability"] == case["vulnerability"]), None)
        got = found["verdict"] if found else "not_reported"
        rows.append({"id": case["id"], "case": case.get("case"), "expected": case["expected"],
                     "expected_reason": case.get("expected_reason"), "got": got,
                     "reason": found["reason"] if found else None, "outcome": classify(case["expected"], got),
                     "evidence": found["evidence"] if found else []})
    outcomes = Counter(r["outcome"] for r in rows)
    return {"cases": len(rows), "outcomes": dict(outcomes),
            # dangerous: a wrong firm answer (objective zero); prudent: "a verifier" where the truth is known
            "errors": {"dangerous": {k: outcomes.get(k, 0) for k in DANGEROUS},
                       "dangerous_total": sum(outcomes.get(k, 0) for k in DANGEROUS),
                       "prudent": outcomes.get("to_verify_instead_of_firm", 0),
                       "other": outcomes.get("other_mismatch", 0)},
            "rows": rows}


def main() -> int:
    p = argparse.ArgumentParser(description="Measure the component analysis on the verification set (read only)")
    p.add_argument("--db", default=DEFAULT_DB)
    p.add_argument("--set", default=SET)
    p.add_argument("--holdout", action="store_true",
                   help="the sealed held-out half: refused before the review and after its single measure")
    p.add_argument("--holdout-development", action="store_true",
                   help="the sealed half again, AFTER its single measure, to see a rule change: a development "
                        "measure, logged apart (component_verification_holdout_dev_*), never replacing the published one")
    a = p.parse_args()
    if a.holdout_development:
        a.set = HOLDOUT
    logs = os.path.join(ROOT, "logs")
    if a.holdout:
        a.set = HOLDOUT
        done = [n for n in os.listdir(logs) if n.startswith(HOLDOUT_LOG_PREFIX)] if os.path.isdir(logs) else []
        if done:
            print(f"refused: the held-out half was already measured ({done[0]}); it is measured once")
            return 2
    with open(a.set, encoding="utf-8") as f:
        doc = json.load(f)
    if a.holdout and doc.get("status") != "reviewed":
        print("refused: the held-out half is not reviewed by the maintainer yet")
        return 2
    cases = doc["cases"]
    conn = sqlite3.connect(f"file:{os.path.abspath(a.db)}?mode=ro", uri=True)
    try:
        report = measure(conn, cases)
    finally:
        conn.close()
    for r in report["rows"]:
        mark = "  " if r["outcome"] == "ok" else "!!"
        print(f"{mark} {r['id']} {r['expected']:<13} got {r['got']:<13} {r['reason'] or '':<22} {r['case'] or ''}")
    e = report["errors"]
    print(f"{report['cases']} cases: {report['outcomes']}")
    print(f"dangerous errors (objective 0): {e['dangerous_total']} {e['dangerous']}; "
          f"prudent errors ('a verifier' where the truth is known): {e['prudent']}; other: {e['other']}")
    os.makedirs(logs, exist_ok=True)
    prefix = (HOLDOUT_LOG_PREFIX if a.holdout else "component_verification_holdout_dev_" if a.holdout_development
              else "component_verification_")
    path = os.path.join(logs, f"{prefix}{datetime.now():%Y%m%d_%H%M%S}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"db": a.db, "set": a.set,
                   **({"development_measure": "after the single published measure; does not replace it"}
                      if a.holdout_development else {}), **report}, f, indent=1, ensure_ascii=False)
    print(f"log: {path}")
    return 1 if e["dangerous_total"] else 0


if __name__ == "__main__":
    sys.exit(main())
