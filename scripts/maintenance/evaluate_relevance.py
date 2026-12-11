"""
Measure the AI-relevance rule against a labelled set of real threats.

Compares the legacy rule (core/classifier.py: any category match, or a
substring match on a short AI vocabulary) with the current rule
(core/relevance.py). Positive class = ai_relevant.
    precision = TP / (TP + FP)   of the threats kept as relevant, how many really are
    recall    = TP / (TP + FN)   of the really relevant threats, how many are kept
A missed AI threat is worse than a kept off-topic one, so recall matters most.

Usage (repo root):
    python scripts/maintenance/evaluate_relevance.py                      # frozen set
    python scripts/maintenance/evaluate_relevance.py --golden tests/fixtures/golden_threats.draft.json
    python scripts/maintenance/evaluate_relevance.py --json
"""

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.relevance import assess_relevance, legacy_is_ai_relevant  # noqa: E402

DEFAULT_GOLDEN = os.path.join(ROOT, "tests", "fixtures", "golden_threats.json")


def load(path):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    return doc, doc["entries"]


def evaluate_rule(entries, predict):
    tp = fp = fn = tn = 0
    errors = []
    for e in entries:
        predicted, reason = predict(e)
        expected = e["expected_ai_relevant"]
        if predicted and expected:
            tp += 1
        elif predicted and not expected:
            fp += 1
        elif expected:
            fn += 1
        else:
            tn += 1
        if predicted != expected:
            errors.append({"id": e["id"], "source": e["source"], "threat_id": e["threat_id"],
                           "expected": expected, "predicted": predicted, "reason": reason,
                           "note": e.get("note", "")})

    def ratio(a, b):
        return round(a / b, 6) if b else None

    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "total": len(entries),
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "accuracy": ratio(tp + tn, len(entries)), "errors": errors}


RULES = {
    "legacy (category match or substring)": lambda e: (legacy_is_ai_relevant(e), "legacy rule"),
    "current (explicit AI term, word boundaries, tool-use filter)": assess_relevance,
}


def evaluate(entries):
    return {name: evaluate_rule(entries, fn) for name, fn in RULES.items()}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Evaluate the AI-relevance rule")
    parser.add_argument("--golden", default=DEFAULT_GOLDEN)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    doc, entries = load(args.golden)
    report = evaluate(entries)
    if args.json:
        print(json.dumps({"status": doc.get("status"), "labelled_by": doc.get("labelled_by"),
                          "rules": report}, ensure_ascii=False, indent=2))
        return 0

    def pct(x):
        return "n/a" if x is None else f"{x * 100:.1f}%"

    print(f"Reference set: {args.golden}")
    print(f"Status: {doc.get('status', 'frozen')}  |  labelled by: {doc.get('labelled_by', '?')}")
    if doc.get("caveat"):
        print(f"Caveat: {doc['caveat']}")
    print(f"{len(entries)} threats, {sum(e['expected_ai_relevant'] for e in entries)} labelled relevant\n")
    for name, r in report.items():
        print(f"== {name}")
        print(f"   precision {pct(r['precision'])}  recall {pct(r['recall'])}  accuracy {pct(r['accuracy'])}"
              f"   (TP {r['tp']} FP {r['fp']} FN {r['fn']} TN {r['tn']})")
        for err in r["errors"]:
            kind = "missed (FN)" if err["expected"] else "kept off-topic (FP)"
            print(f"   - {err['id']} {err['source']} {err['threat_id']}: {kind} - {err['reason']}")
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
