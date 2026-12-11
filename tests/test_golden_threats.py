"""
Validity of the frozen relevance reference set (tests/fixtures/golden_threats.json,
labels proposed by Claude, reviewed and corrected by Chris) and regression
floors for the AI-relevance rule measured against it.
"""

import json
import unittest
from collections import Counter
from pathlib import Path

from core.relevance import assess_relevance

GOLDEN = Path(__file__).resolve().parent / "fixtures" / "golden_threats.json"

# Development figures: the rule was tuned on this same set (see the
# "caveat" field) - a second, unseen set is needed for an honest estimate.
# Measured 2026-12-11 on the frozen set (checkpoint 3):
#   legacy rule   P 24/34 = 70.6%  R 24/30 = 80.0%
#   current rule  P 30/37 = 81.1%  R 30/30 = 100%
# A floor, not a target - recall first (a missed AI threat is worse than
# a kept off-topic one). Never lower it to make a regression pass.
PRECISION_FLOOR = 0.81
RECALL_FLOOR = 1.0


class TestGoldenThreatsSet(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(GOLDEN, encoding="utf-8") as f:
            cls.doc = json.load(f)
        cls.entries = cls.doc["entries"]

    def test_header(self):
        self.assertIn("comme arme", self.doc["scope"])
        self.assertTrue(self.doc["status"].startswith("frozen"))
        self.assertIn("Chris", self.doc["labelled_by"])
        self.assertIn("unseen", self.doc["caveat"])

    def test_fields_and_ids(self):
        ids = [e["id"] for e in self.entries]
        self.assertEqual(len(ids), 60)
        self.assertEqual(len(set(ids)), 60)
        for e in self.entries:
            with self.subTest(entry=e["id"]):
                self.assertIsInstance(e["expected_ai_relevant"], bool)
                for field in ("threat_id", "source", "title", "description", "note"):
                    self.assertTrue(e[field])

    def test_balanced_and_mixed_sources(self):
        labels = Counter(e["expected_ai_relevant"] for e in self.entries)
        self.assertEqual(labels[True], labels[False])
        self.assertGreaterEqual(len({e["source"] for e in self.entries}), 8)

    def test_floors(self):
        tp = fp = fn = 0
        for e in self.entries:
            predicted = assess_relevance(e)[0]
            tp += predicted and e["expected_ai_relevant"]
            fp += predicted and not e["expected_ai_relevant"]
            fn += (not predicted) and e["expected_ai_relevant"]
        self.assertGreaterEqual(tp / (tp + fp), PRECISION_FLOOR)
        self.assertGreaterEqual(tp / (tp + fn), RECALL_FLOOR)


if __name__ == "__main__":
    unittest.main()
