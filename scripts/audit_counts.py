"""
Audit of the figures shown by the API (/v1) and the dashboards: the same
core.stats functions, printed, so that every number on screen can be
reproduced (Vague D1 part 5). Read only: the database is opened with
mode=ro and nothing is written, not even a log.

    python scripts/audit_counts.py                     # default view, summary
    python scripts/audit_counts.py --json              # everything, as JSON
    python scripts/audit_counts.py --include-duplicates --include-non-relevant ...
"""

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core.paths import THREATS_DB  # noqa: E402
from core.stats import audit, connect_ro  # noqa: E402
from core.views import INCLUSIONS, default_view  # noqa: E402


def collect(db_path, **inclusions) -> dict:
    conn = connect_ro(db_path)
    try:
        return audit(conn, default_view(**inclusions))
    finally:
        conn.close()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=os.path.join(ROOT, THREATS_DB) if not os.path.isabs(THREATS_DB) else THREATS_DB)
    ap.add_argument("--json", action="store_true")
    for k in INCLUSIONS:
        ap.add_argument("--" + k.replace("_", "-"), action="store_true")
    args = ap.parse_args(argv)
    data = collect(args.db, **{k: getattr(args, k) for k in INCLUSIONS})
    if args.json:
        print(json.dumps(data, indent=1, ensure_ascii=False, default=str))
        return 0
    ov, t = data["overview"], data["overview"]["tiles"]
    v = ov["view"]
    print("VIEW: " + ("default" if v["default"] else "NOT the default view - also includes: " + ", ".join(v["included"])))
    print(f"  excluded: {', '.join(v['excluded']) or 'nothing'}")
    print(f"Threats: {t['total']}  (vulnerabilities {t['vulnerabilities']}: classic flaw in an AI system "
          f"{t['vulnerabilities_classic']}, AI-specific {t['vulnerabilities_ai_specific']}, "
          f"unclassified {t['vulnerabilities_ai_unclassified']}; KEV {t['vulnerabilities_kev']}; "
          f"distinct products {t['distinct_products']})")
    ag = ov["agents"]
    print(f"Linked to an AI agent: {ag['linked']} (agent-specific risk {ag['agent_specific']}, classic flaw "
          f"{ag['classic']}, undetermined {ag['undetermined']}; by item_type: "
          + ", ".join(f"{k} {v}" for k, v in ag["by_item_type"].items()) + ")")
    last = t["last_collection"]["last_success"]
    print(f"Last successful collection: {last['finished_at'] if last else 'none recorded'}")
    print("By item_type: " + ", ".join(f"{r['value']} {r['count']}" for r in ov["by_item_type"]))
    print("By source:    " + ", ".join(f"{r['value']} {r['count']}" for r in ov["by_source"]))
    for axis in ("weakness", "ai", "asi"):
        a = data["axes"][axis]
        print(f"Axis {axis}: " + ", ".join(f"{r['value']} {r['count']}" for r in a["categories"])
              + " | out of category: " + ", ".join(f"{r['value']} {r['count']}" for r in a["out_of_category"])
              + f" | low confidence {a['low_confidence_share']:.1%}")
    p = data["products"]
    print(f"Products (vulnerabilities): {p['distinct_products']} distinct, top {p['top'][0]['product'] if p['top'] else '-'} "
          f"{p['top_share']:.1%} of those with a product, {p['without_product']} without product")
    s = data["severity"]
    print("Severity by source: " + "; ".join(f"{src}: " + ", ".join(f"{k} {c}" for k, c in sorted(sev.items(), key=str))
                                            for src, sev in s["by_source_and_severity"].items()))
    print(f"KEV: {s['kev']['count']} (ransomware use known: {s['kev']['ransomware_known']})")
    d = data["rule_drift"]
    print("Stored classification differing from the current rules (" + d["scope"] + "): " + "; ".join(
        f"{axis} {d[axis]['differs']}/{d[axis]['checked']} (value {d[axis]['value_differs']}; "
        f"in the view {d[axis]['in_view']['differs']}/{d[axis]['in_view']['checked']}; "
        f"manual {d[axis]['manual']}, from the duplicate group {d[axis].get('group', 0)}, "
        f"unclassified {d[axis]['unclassified']})" for axis in ("weakness", "ai", "asi")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
