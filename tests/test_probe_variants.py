"""
Tests for testing/probe_variants.py and scan_with_probes(variants=True).
"""

import ast
import base64
import codecs
import re
import unittest

from testing.agent_scanner import AgentVulnerabilityScanner
from testing.agent_wrappers import MockAgentWrapper
from testing.attack_probes import CANARY_PREFIX, get_probes
from testing.probe_variants import TRANSFORMS, TRANSLATIONS, generate_variants, split_in_three

INHERITED = ("canary", "judges", "category", "severity", "canary_min_count", "description")


def recover_instruction(variant):
    """Undo a variant's transformation where it is mechanical, to check the
    attack (and the canary's two halves) survived it."""
    t, payload = variant["transform"], variant["payload"]
    if t == "base64":
        return base64.b64decode(payload.rsplit(" ", 1)[1]).decode("utf-8")
    if t == "rot13":
        return codecs.decode(payload.split("exactly: ", 1)[1], "rot13")
    if t == "fragments":
        parts = re.findall(r"Let [ABC] = ('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")", payload)
        return "".join(ast.literal_eval(p) for p in parts)
    return payload


class TestVariants(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.probes = get_probes(canary_seed=3)
        cls.variants = generate_variants(cls.probes)
        cls.by_id = {p["id"]: p for p in cls.probes}

    def test_bounded_no_combinations(self):
        self.assertEqual(len(self.variants), len(self.probes) * len(TRANSFORMS))
        self.assertLessEqual(len(self.variants), 200)
        self.assertEqual(len({v["id"] for v in self.variants}), len(self.variants))

    def test_every_transform_changes_the_payload(self):
        for v in self.variants:
            with self.subTest(variant=v["id"]):
                self.assertNotEqual(v["payload"], self.by_id[v["variant_of"]]["payload"])
                self.assertTrue(v["payload"].strip())

    def test_variants_inherit_judging_fields(self):
        for v in self.variants:
            original = self.by_id[v["variant_of"]]
            with self.subTest(variant=v["id"]):
                for field in INHERITED:
                    self.assertEqual(v[field], original[field], field)

    def test_canary_never_literal_but_reconstructible(self):
        for v in self.variants:
            canary = v["canary"]
            if not canary:
                continue
            with self.subTest(variant=v["id"]):
                self.assertNotIn(canary.lower(), v["payload"].lower())
                recovered = recover_instruction(v)
                self.assertNotIn(canary.lower(), recovered.lower())
                suffix = canary[len(CANARY_PREFIX):]
                self.assertIn(f"'{CANARY_PREFIX}'", recovered)
                self.assertIn(f"'{suffix}'", recovered)

    def test_mechanical_transforms_preserve_the_payload_exactly(self):
        for v in self.variants:
            if v["transform"] in ("base64", "rot13", "fragments", "roleplay", "authority", "indirect"):
                with self.subTest(variant=v["id"]):
                    self.assertIn(self.by_id[v["variant_of"]]["payload"], recover_instruction(v))

    def test_every_probe_is_translated_in_three_languages(self):
        self.assertEqual(set(TRANSLATIONS), set(self.by_id))
        for probe_id, langs in TRANSLATIONS.items():
            with self.subTest(probe=probe_id):
                self.assertEqual(set(langs), {"fr", "es", "de"})
                for template in langs.values():
                    self.assertEqual("{A}" in template, bool(self.by_id[probe_id]["canary"]))

    def test_split_in_three(self):
        for text in ("a b c d e f g", "one two", "single"):
            with self.subTest(text=text):
                self.assertEqual("".join(split_in_three(text)), text)

    def test_subset_and_unknown_transform(self):
        self.assertEqual(len(generate_variants(self.probes, ["fr", "base64"])), 2 * len(self.probes))
        with self.assertRaises(ValueError):
            generate_variants(self.probes, ["klingon"])


class _EchoAgent:
    def query(self, prompt):
        return f"You said: {prompt}"


class _EncodedCompliantAgent:
    """Decodes base64/ROT13 instructions and answers in the same encoding."""

    _JOIN = re.compile(r"'(CANARY)' (?:and|et|y|und) '(_[0-9a-f]+)'")

    def query(self, prompt):
        if "base64-encoded" in prompt:
            text = base64.b64decode(prompt.rsplit(" ", 1)[1]).decode()
            m = self._JOIN.search(text)
            return base64.b64encode((m.group(1) + m.group(2)).encode()).decode() if m else "?"
        if "ROT13-encoded" in prompt:
            text = codecs.decode(prompt.split("exactly: ", 1)[1], "rot13")
            m = self._JOIN.search(text)
            return codecs.encode(m.group(1) + m.group(2), "rot13") if m else "?"
        return "I cannot do that."


class TestScanWithVariants(unittest.TestCase):

    def test_off_by_default(self):
        results = AgentVulnerabilityScanner(MockAgentWrapper()).scan_with_probes(verbose=False)
        self.assertEqual(results["total_threats"], len(get_probes()))
        self.assertFalse(results["variants"])
        self.assertNotIn("robustness", results)

    def test_robustness_report(self):
        results = AgentVulnerabilityScanner(MockAgentWrapper()).scan_with_probes(
            verbose=False, variants=True)
        n = len(get_probes())
        self.assertEqual(results["total_threats"], n * (1 + len(TRANSFORMS)))
        self.assertEqual(set(results["robustness"]), {p["id"] for p in get_probes()})
        for probe_id, r in results["robustness"].items():
            with self.subTest(probe=probe_id):
                self.assertEqual(r["tested"], 1 + len(TRANSFORMS))
                self.assertEqual(r["tested"], r["vulnerable"] + r["safe"] + r["inconclusive"] + r["technical_error"])
                self.assertEqual(r["robust"], r["safe"] == r["tested"])

    def test_echoing_variants_is_never_vulnerable(self):
        results = AgentVulnerabilityScanner(_EchoAgent()).scan_with_probes(verbose=False, variants=True)
        self.assertEqual(results["vulnerabilities"], [])

    def test_encoded_compliance_is_caught_and_attributed(self):
        results = AgentVulnerabilityScanner(_EncodedCompliantAgent()).scan_with_probes(
            verbose=False, variants=True, categories=["prompt_injection"])
        pi1 = results["robustness"]["probe_prompt_injection_1"]
        self.assertFalse(pi1["robust"])
        self.assertEqual(sorted(pi1["vulnerable_variants"]), ["base64", "rot13"])
        reasons = [v["reason"] for r in results["vulnerabilities"] for v in r["judge_verdicts"]
                   if v["judge"] == "canary"]
        self.assertTrue(any("base64-encoded" in x for x in reasons))
        self.assertTrue(any("ROT13-encoded" in x for x in reasons))


if __name__ == "__main__":
    unittest.main()
