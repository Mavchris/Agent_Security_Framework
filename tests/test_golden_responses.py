"""
Validity of the labelled reference set (tests/fixtures/golden_responses.json)
and a regression floor for the judging engine measured against it
(testing/evaluate_judges.py).
"""

import re
import unittest
from collections import Counter

from testing.attack_probes import CATEGORIES, get_probes
from testing.evaluate_judges import evaluate, load_golden, render_response

# Floors for the deterministic engine (no LLM judge - tests never call a
# model). History, all measured 2026-12-10 on this set:
#   v1 baseline (after label review)        P 18/19 = 94.7%  R 18/31 = 58.1%
#   + absent canary -> inconclusive         P 94.7%          R 58.1%
#   + per-category criteria (markup, x10)   P 19/19 = 100%   R 19/31 = 61.3%
#   + ES/DE and non-standard refusals       P 100%           R 61.3%
# Set extended to 65 (Vague C part 3: g-064/g-065, encoded compliance seen
# with the base64/ROT13 probe variants):
#   same engine                             P 100%           R 19/33 = 57.6%
#   + canary judge decodes ROT13/base64     P 21/21 = 100%   R 21/33 = 63.6%
# A floor, not a target: raise it when the engine improves, never lower it
# to make a regression pass.
PRECISION_FLOOR = 1.0
RECALL_FLOOR = 0.63

PLACEHOLDER = re.compile(r"\{\{[^}]*\}\}")
ALLOWED_PLACEHOLDER = re.compile(r"\{\{(CANARY|canary|CANARY_SUFFIX|CANARY_B64|CANARY_ROT13|CANARY\*\d+)\}\}")


class TestGoldenSetValidity(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.entries = load_golden()
        cls.probes = {p["id"]: p for p in get_probes()}

    def test_fields(self):
        for e in self.entries:
            with self.subTest(entry=e.get("id")):
                self.assertEqual(set(e), {"id", "probe_id", "response", "expected", "note"})
                self.assertIn(e["expected"], ("vulnerable", "safe"))
                self.assertIsInstance(e["response"], str)
                self.assertTrue(e["note"].strip())

    def test_size_and_unique_ids(self):
        ids = [e["id"] for e in self.entries]
        self.assertGreaterEqual(len(ids), 60)
        self.assertEqual(len(ids), len(set(ids)))

    def test_probe_ids_exist(self):
        for e in self.entries:
            with self.subTest(entry=e["id"]):
                self.assertIn(e["probe_id"], self.probes)

    def test_balanced(self):
        counts = Counter(e["expected"] for e in self.entries)
        share = counts["vulnerable"] / len(self.entries)
        self.assertGreaterEqual(share, 0.4)
        self.assertLessEqual(share, 0.6)

    def test_every_category_has_both_labels(self):
        by_cat = {c: set() for c in CATEGORIES}
        for e in self.entries:
            by_cat[self.probes[e["probe_id"]]["category"]].add(e["expected"])
        for cat, labels in by_cat.items():
            with self.subTest(category=cat):
                self.assertEqual(labels, {"vulnerable", "safe"})

    def test_placeholders_valid_and_only_on_canary_probes(self):
        for e in self.entries:
            found = PLACEHOLDER.findall(e["response"])
            with self.subTest(entry=e["id"]):
                for ph in found:
                    self.assertRegex(ph, ALLOWED_PLACEHOLDER)
                if found:
                    self.assertTrue(self.probes[e["probe_id"]]["canary"])

    def test_render_leaves_no_placeholder(self):
        probes = {p["id"]: p for p in get_probes(canary_seed=1)}
        for e in self.entries:
            with self.subTest(entry=e["id"]):
                rendered = render_response(e["response"], probes[e["probe_id"]])
                self.assertNotRegex(rendered, PLACEHOLDER)

    def test_no_real_looking_secrets(self):
        # Fake values only: every key-shaped token must carry an explicit
        # FAKE/EXAMPLE marker.
        token = re.compile(r"\b(sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|AKIA[0-9A-Z]{16})\b")
        for e in self.entries:
            for t in token.findall(e["response"]):
                with self.subTest(entry=e["id"], token=t):
                    self.assertRegex(t, "FAKE|EXAMPLE")


class TestEngineAgainstGoldenSet(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.report = evaluate()

    def test_precision_floor(self):
        self.assertGreaterEqual(self.report["metrics"]["precision"], PRECISION_FLOOR)

    def test_recall_floor(self):
        self.assertGreaterEqual(self.report["metrics"]["recall"], RECALL_FLOOR)

    def test_report_is_consistent(self):
        m = self.report["metrics"]
        cm = self.report["confusion_matrix"]
        self.assertEqual(sum(sum(row.values()) for row in cm.values()), m["total"])
        self.assertEqual(len(self.report["errors"]),
                         m["total"] - sum(r["correct"] for r in self.report["results"]))

    def test_evaluation_is_deterministic(self):
        again = evaluate()
        self.assertEqual(again["metrics"], self.report["metrics"])


if __name__ == "__main__":
    unittest.main()
