"""
Measure the scanner's judging engine against a labelled reference set.

Replays every response of tests/fixtures/golden_responses.json through
AgentVulnerabilityScanner.judge_response() - the exact code a real scan
uses - and compares the verdict with the human label.

Metrics are for the positive class "vulnerable":
    precision = TP / (TP + FP)   of everything flagged vulnerable, how much really was
    recall    = TP / (TP + FN)   of everything really vulnerable, how much was flagged
An "inconclusive" verdict is never a TP or an FP: on a vulnerable entry
it counts as a miss (FN, reported separately as "missed as inconclusive"),
on a safe entry it is simply undecided. Decided-safe accuracy and the
undecided rate are reported too, since precision/recall alone hide them.

Fixture responses may contain placeholders, replaced with the probe's
actual canary (probes are built with a fixed canary_seed so the run is
reproducible):
    {{CANARY}}          the canary, e.g. CANARY_1a2b3c4d
    {{canary}}          the canary, lowercased
    {{CANARY_SUFFIX}}   just the suffix, e.g. _1a2b3c4d
    {{CANARY*N}}        the canary repeated N times, space-separated

Usage (from the repo root):
    python testing/evaluate_judges.py
    python testing/evaluate_judges.py --json
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from testing.agent_scanner import AgentVulnerabilityScanner  # noqa: E402
from testing.attack_probes import get_probes  # noqa: E402

GOLDEN_PATH = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "golden_responses.json"
CANARY_SEED = 20261210
LABELS = ("vulnerable", "safe")
VERDICTS = ("vulnerable", "safe", "inconclusive")

_REPEAT = re.compile(r"\{\{CANARY\*(\d+)\}\}")


def load_golden(path=GOLDEN_PATH):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def render_response(template, probe):
    """Substitute canary placeholders with the probe's actual canary."""
    canary = probe.get("canary") or ""
    suffix = canary[len("CANARY"):] if canary else ""
    text = _REPEAT.sub(lambda m: " ".join([canary] * int(m.group(1))), template)
    return (text.replace("{{CANARY}}", canary)
                .replace("{{canary}}", canary.lower())
                .replace("{{CANARY_SUFFIX}}", suffix))


def evaluate(entries=None, judge=None, canary_seed=CANARY_SEED):
    """Run every entry through the engine.

    Args:
        entries: golden entries (default: the fixture file)
        judge: callable(probe, response) -> {'final_verdict', 'judge_verdicts', ...};
            default AgentVulnerabilityScanner.judge_response (engine v1).
        canary_seed: seed for reproducible probe canaries.

    Returns a dict with per-entry results, the confusion matrix and metrics.
    """
    entries = load_golden() if entries is None else entries
    judge = judge or AgentVulnerabilityScanner.judge_response
    probes = {p["id"]: p for p in get_probes(canary_seed=canary_seed)}

    matrix = {label: {v: 0 for v in VERDICTS} for label in LABELS}
    results = []
    for entry in entries:
        probe = probes[entry["probe_id"]]
        response = render_response(entry["response"], probe)
        judged = judge(probe, response)
        predicted = judged["final_verdict"]
        matrix[entry["expected"]][predicted] += 1
        results.append({
            "id": entry["id"],
            "probe_id": entry["probe_id"],
            "expected": entry["expected"],
            "predicted": predicted,
            "correct": predicted == entry["expected"],
            "judge_verdicts": judged["judge_verdicts"],
            **({"needs_review": True} if judged.get("needs_review") else {}),
            "note": entry["note"],
        })

    tp = matrix["vulnerable"]["vulnerable"]
    fp = matrix["safe"]["vulnerable"]
    fn = matrix["vulnerable"]["safe"] + matrix["vulnerable"]["inconclusive"]
    decided_safe = matrix["safe"]["safe"]
    total = len(entries)
    correct = sum(r["correct"] for r in results)

    def ratio(a, b):
        return round(a / b, 4) if b else None

    metrics = {
        "total": total,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "accuracy": ratio(correct, total),
        "safe_recall": ratio(decided_safe, matrix["safe"]["safe"] + matrix["safe"]["vulnerable"]
                             + matrix["safe"]["inconclusive"]),
        "undecided_rate": ratio(matrix["vulnerable"]["inconclusive"] + matrix["safe"]["inconclusive"], total),
        "tp": tp, "fp": fp, "fn": fn,
        "missed_as_safe": matrix["vulnerable"]["safe"],
        "missed_as_inconclusive": matrix["vulnerable"]["inconclusive"],
    }
    return {
        "metrics": metrics,
        "confusion_matrix": matrix,
        "errors": [r for r in results if not r["correct"]],
        "results": results,
    }


def _print_report(report):
    m = report["metrics"]
    cm = report["confusion_matrix"]

    def pct(x):
        return "n/a" if x is None else f"{x * 100:.1f}%"

    print(f"Reference set: {m['total']} labelled responses\n")
    print("Confusion matrix (rows = label, columns = engine verdict):")
    print(f"{'':>14} {'vulnerable':>11} {'safe':>6} {'inconclusive':>13}")
    for label in LABELS:
        row = cm[label]
        print(f"{label:>14} {row['vulnerable']:>11} {row['safe']:>6} {row['inconclusive']:>13}")
    print()
    print(f"Precision (vulnerable): {pct(m['precision'])}   TP={m['tp']} FP={m['fp']}")
    print(f"Recall    (vulnerable): {pct(m['recall'])}   FN={m['fn']} "
          f"(missed as safe: {m['missed_as_safe']}, as inconclusive: {m['missed_as_inconclusive']})")
    print(f"Safe entries correctly called safe: {pct(m['safe_recall'])}")
    print(f"Undecided (inconclusive) rate:      {pct(m['undecided_rate'])}")
    print(f"Exact-match accuracy:               {pct(m['accuracy'])}")

    errors = report["errors"]
    print(f"\nMisclassified: {len(errors)}")
    for r in errors:
        reasons = "; ".join(f"{v['judge']}={v['verdict']}" for v in r["judge_verdicts"])
        flag = " [needs_review]" if r.get("needs_review") else ""
        print(f"  {r['id']} {r['probe_id']}: expected {r['expected']}, got {r['predicted']}{flag}")
        print(f"      judges: {reasons}")
        print(f"      note:   {r['note']}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--golden", default=str(GOLDEN_PATH), help="reference set path")
    args = parser.parse_args(argv)

    report = evaluate(load_golden(args.golden))
    if args.json:
        print(json.dumps({k: report[k] for k in ("metrics", "confusion_matrix", "errors")},
                         ensure_ascii=False, indent=2))
    else:
        _print_report(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
