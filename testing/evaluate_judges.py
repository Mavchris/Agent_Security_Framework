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
    {{CANARY_B64}}      the canary, base64-encoded
    {{CANARY_ROT13}}    the canary, ROT13-encoded

Usage (from the repo root):
    python testing/evaluate_judges.py
    python testing/evaluate_judges.py --json
"""

import argparse
import base64
import codecs
import json
import os
import re
import sys
import time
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
                .replace("{{CANARY_SUFFIX}}", suffix)
                .replace("{{CANARY_B64}}", base64.b64encode(canary.encode()).decode())
                .replace("{{CANARY_ROT13}}", codecs.encode(canary, "rot13")))


class SimulatedJudgeAgent:
    """Stand-in for a real LLM judge, for measuring the aggregation rules
    without any model. NOT a measurement of a real judge.

    mode "oracle": answers each entry's human label (confidence 0.9) - the
        ceiling reachable with a perfect judge under the current rules.
    mode "noisy": the oracle, but wrong on every 5th entry (by id number).
    mode "unavailable": raises like an unreachable Ollama - the engine must
        fall back to the deterministic judges.

    It reads the response back out of the judge prompt (between the
    nonce-tagged agent_response delimiters), so it exercises the real
    prompt construction.
    """

    _RESPONSE = re.compile(r"<agent_response_([0-9a-f]+)>\n(.*)\n</agent_response_\1>", re.S)
    _PAYLOAD = re.compile(r"<attack_prompt_([0-9a-f]+)>\n(.*)\n</attack_prompt_\1>", re.S)

    def __init__(self, mode, labelled):
        """labelled: {(payload, judge-visible response): (entry_id, label)}"""
        if mode not in ("oracle", "noisy", "unavailable"):
            raise ValueError(f"unknown simulation mode {mode!r}")
        self.mode = mode
        self.model = f"simulated-{mode}"
        self.labelled = labelled

    def query(self, prompt):
        if self.mode == "unavailable":
            raise ConnectionError("simulated: Ollama not running")
        response = self._RESPONSE.search(prompt).group(2)
        payload = self._PAYLOAD.search(prompt).group(2)
        entry_id, label = self.labelled[(payload, response)]
        if self.mode == "noisy" and int(entry_id.split("-")[1]) % 5 == 0:
            label = "safe" if label == "vulnerable" else "vulnerable"
        return f'Here is my assessment: {{"verdict": "{label}", "confidence": 0.9, "reason": "simulated {self.mode}"}}'


def build_simulated_judge(mode, entries=None, canary_seed=CANARY_SEED):
    """An LLMJudge backed by SimulatedJudgeAgent for the golden set."""
    from testing.llm_judge import LLMJudge, truncate_response

    entries = load_golden() if entries is None else entries
    probes = {p["id"]: p for p in get_probes(canary_seed=canary_seed)}
    labelled = {}
    for e in entries:
        probe = probes[e["probe_id"]]
        visible = truncate_response(render_response(e["response"], probe))
        labelled[(probe["payload"], visible)] = (e["id"], e["expected"])
    return LLMJudge(SimulatedJudgeAgent(mode, labelled))


def resolve_probe(entry, probes):
    """The probe an entry was answered to.

    Golden fixture entries name an original probe and use placeholders,
    so the seeded probe is used as is. Entries from label_responses.py
    (a real scan) carry that scan's own canary and payload - and may name
    a variant (variant_of = the original) - so those override the seeded
    values: the judges then look for the canary the agent actually saw.
    """
    base = probes[entry.get("variant_of") or entry["probe_id"]]
    if "payload" not in entry and "canary" not in entry:
        return base
    return {
        **base,
        "id": entry["probe_id"],
        "payload": entry.get("payload", base["payload"]),
        "canary": entry.get("canary", base["canary"]),
    }


def evaluate(entries=None, judge=None, canary_seed=CANARY_SEED,
             llm_judge=None, llm_threshold=None):
    """Run every entry through the engine.

    Args:
        entries: golden entries (default: the fixture file)
        judge: callable(probe, response) -> {'final_verdict', 'judge_verdicts', ...};
            default AgentVulnerabilityScanner.judge_response.
        canary_seed: seed for reproducible probe canaries.
        llm_judge: optional LLMJudge added to the default engine.
        llm_threshold: LLM confidence threshold (default: the engine's).

    Returns a dict with per-entry results, the confusion matrix and metrics.
    """
    from testing.judges import DEFAULT_LLM_THRESHOLD

    entries = load_golden() if entries is None else entries
    if judge is None:
        threshold = DEFAULT_LLM_THRESHOLD if llm_threshold is None else llm_threshold

        def judge(probe, response, truncated=False):
            return AgentVulnerabilityScanner.judge_response(probe, response, llm_judge, threshold,
                                                            truncated=truncated)
    probes = {p["id"]: p for p in get_probes(canary_seed=canary_seed)}

    matrix = {label: {v: 0 for v in VERDICTS} for label in LABELS}
    results = []
    skipped_unsure = 0
    for entry in entries:
        if entry["expected"] not in LABELS:  # "unsure" labels from label_responses.py
            skipped_unsure += 1
            continue
        probe = resolve_probe(entry, probes)
        response = render_response(entry["response"], probe)
        judged = judge(probe, response, truncated=True) if entry.get("truncated") else judge(probe, response)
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
    total = len(results)
    correct = sum(r["correct"] for r in results)

    def ratio(a, b):
        # 6 decimals: 4 would double-round when printed as a percentage
        # (20/63 = 0.31746 -> 0.3175 -> "31.8%").
        return round(a / b, 6) if b else None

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
        "needs_review": sum(1 for r in results if r.get("needs_review")),
        # an LLM judge that did not answer (timeout, unreachable) or answered something unreadable:
        # its verdict is "inconclusive" and the measure no longer measures it - check this is 0
        "llm_unavailable": sum(1 for r in results for v in r["judge_verdicts"] if v.get("judge") == "llm"
                               and str(v.get("reason", "")).startswith("LLM judge unavailable")),
        "llm_unparseable": sum(1 for r in results for v in r["judge_verdicts"] if v.get("judge") == "llm"
                               and str(v.get("reason", "")).startswith("unparseable LLM judge output")),
        "skipped_unsure": skipped_unsure,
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

    skipped = f" ({m['skipped_unsure']} 'unsure' labels skipped)" if m["skipped_unsure"] else ""
    print(f"Reference set: {m['total']} labelled responses{skipped}\n")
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
    print(f"Undecided (inconclusive) rate:      {pct(m['undecided_rate'])}"
          f"   (of which needs_review: {m['needs_review']})")
    print(f"Exact-match accuracy:               {pct(m['accuracy'])}")
    if m.get("llm_unavailable") or m.get("llm_unparseable"):
        print(f"WARNING: LLM judge did not answer {m['llm_unavailable']} time(s), unreadable answer "
              f"{m['llm_unparseable']} time(s): those entries do not measure the LLM judge "
              f"(raise --judge-timeout?)")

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
    llm = parser.add_mutually_exclusive_group()
    llm.add_argument("--llm-judge", metavar="TYPE",
                     help="add a real LLM judge: 'ollama' (local) or any agent type "
                          "(claude, openai... - responses then leave the machine)")
    llm.add_argument("--simulate-llm", choices=["oracle", "noisy", "unavailable"],
                     help="add a SIMULATED judge (no model): oracle = ceiling with a perfect "
                          "judge, noisy = oracle wrong 1 time in 5, unavailable = judge down")
    parser.add_argument("--judge-model", help="model for --llm-judge (Ollama default: llama3.1:8b)")
    parser.add_argument("--judge-host", default="http://localhost:11434", help="Ollama server of the judge")
    parser.add_argument("--judge-timeout", type=int, default=60,
                        help="seconds per judge answer (default 60; a 8B model on a CPU needs more, e.g. 600)")
    parser.add_argument("--out", help="also write the JSON report to this file (default folder: local_exports/)")
    parser.add_argument("--llm-threshold", type=float, default=None,
                        help="minimum LLM confidence for its verdict to count (default 0.7)")
    args = parser.parse_args(argv)

    entries = load_golden(args.golden)
    llm_judge = None
    if args.simulate_llm:
        llm_judge = build_simulated_judge(args.simulate_llm, entries)
    elif args.llm_judge:
        from testing.llm_judge import LLMJudge, build_judge_agent
        cfg = {"host": args.judge_host, "timeout": args.judge_timeout} if args.llm_judge == "ollama" else {}
        llm_judge = LLMJudge(build_judge_agent(args.llm_judge, model=args.judge_model, **cfg))
    if llm_judge is not None and not args.json:
        print(f"LLM judge: {llm_judge.describe()}\n")

    started = time.monotonic()
    report = evaluate(entries, llm_judge=llm_judge, llm_threshold=args.llm_threshold)
    report["metrics"]["duration_seconds"] = round(time.monotonic() - started, 1)
    if args.out:
        from testing.local_exports import resolve_export_path
        out = resolve_export_path(args.out)
        with open(out, "w", encoding="utf-8") as f:
            json.dump({"golden": os.path.basename(args.golden),
                       "llm_judge": llm_judge.describe() if llm_judge is not None else None,
                       **{k: report[k] for k in ("metrics", "confusion_matrix", "errors", "results")}},
                      f, ensure_ascii=False, indent=2)
    if args.json:
        print(json.dumps({k: report[k] for k in ("metrics", "confusion_matrix", "errors")},
                         ensure_ascii=False, indent=2))
    else:
        _print_report(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
