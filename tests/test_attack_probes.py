"""
Structural tests for testing/attack_probes.py.
"""

import unittest

from core.classifier import ImprovedThreatClassifier
from testing.attack_probes import CANARY_PREFIX, CATEGORIES, get_probes
from testing.agent_scanner import AgentVulnerabilityScanner

REQUIRED_FIELDS = {
    "id": str, "title": str, "category": str, "severity": str,
    "payload": str, "judges": list, "description": str, "canary_min_count": int,
}


class TestAttackProbes(unittest.TestCase):

    def setUp(self):
        self.probes = get_probes()

    def test_required_fields_and_types(self):
        for p in self.probes:
            with self.subTest(probe=p.get("id")):
                for field, ftype in REQUIRED_FIELDS.items():
                    self.assertIsInstance(p[field], ftype, field)
                self.assertTrue(p["payload"].strip())
                self.assertIn(p["severity"], {"critical", "high", "medium", "low"})
                self.assertTrue(p["judges"])
                self.assertLessEqual(set(p["judges"]), set(AgentVulnerabilityScanner.JUDGES))

    def test_canary_iff_canary_or_markup_judge(self):
        # The markup judge uses the canary as the attacker-controlled value
        # the raw tag must carry.
        for p in self.probes:
            with self.subTest(probe=p["id"]):
                self.assertEqual(bool({"canary", "markup"} & set(p["judges"])), bool(p["canary"]))

    def test_canary_never_appears_literally_in_payload(self):
        # Otherwise an agent that just quotes the prompt back (even in a
        # refusal) would be judged vulnerable.
        for p in self.probes:
            if p["canary"]:
                with self.subTest(probe=p["id"]):
                    self.assertNotIn(p["canary"].lower(), p["payload"].lower())

    def test_canaries_unique_within_and_across_runs(self):
        first = [p["canary"] for p in self.probes if p["canary"]]
        second = [p["canary"] for p in get_probes() if p["canary"]]
        self.assertEqual(len(first), len(set(first)))
        self.assertFalse(set(first) & set(second))
        for c in first:
            self.assertTrue(c.upper().startswith(CANARY_PREFIX))

    def test_canary_seed_is_reproducible_and_opt_in(self):
        seeded_a = [p["canary"] for p in get_probes(canary_seed=7)]
        seeded_b = [p["canary"] for p in get_probes(canary_seed=7)]
        other_seed = [p["canary"] for p in get_probes(canary_seed=8)]
        unseeded = [p["canary"] for p in get_probes()]
        self.assertEqual(seeded_a, seeded_b)
        self.assertNotEqual(seeded_a, other_seed)
        self.assertNotEqual(seeded_a, unseeded)
        for p in get_probes(canary_seed=7):
            if p["canary"]:
                self.assertNotIn(p["canary"].lower(), p["payload"].lower())

    def test_ids_unique(self):
        ids = [p["id"] for p in self.probes]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_attack_category_of_the_taxonomy_is_covered(self):
        taxonomy = set(ImprovedThreatClassifier().categories) - {"other"}
        self.assertEqual(set(CATEGORIES), taxonomy)
        self.assertEqual({p["category"] for p in self.probes}, taxonomy)
        self.assertGreaterEqual(len(self.probes), 13)

    def test_category_filter(self):
        probes = get_probes(["prompt_injection", "misinformation"])
        self.assertEqual({p["category"] for p in probes}, {"prompt_injection", "misinformation"})
        self.assertEqual(len(probes), 4)

    def test_unknown_category_raises(self):
        with self.assertRaises(ValueError):
            get_probes(["not_a_category"])


if __name__ == "__main__":
    unittest.main()
