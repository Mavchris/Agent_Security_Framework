"""
Tests for scrapers/atlas_scraper.py on a recorded excerpt of ATLAS.yaml
(structure as published in mitre-atlas/atlas-data v2026.11) - no network.
"""

import unittest
from unittest.mock import MagicMock, patch

import yaml

from scrapers.atlas_scraper import AtlasScraper

RECORDED_YAML = """
id: ATLAS
name: Adversarial Threat Landscape for AI Systems
version: 5.6.0
matrices:
- id: ATLAS
  name: ATLAS Matrix
  tactics:
  - id: AML.TA0002
    name: Reconnaissance
  techniques:
  - id: AML.T0051
    name: LLM Prompt Injection
    object-type: technique
    description: An adversary may craft malicious prompts as inputs to an LLM.
    tactics: [AML.TA0005]
    created_date: 2023-10-25
    modified_date: 2025-04-09
    maturity: realized
  - id: AML.T0051.000
    name: Direct
    object-type: technique
    description: An adversary may inject prompts directly.
    created_date: 2023-10-25
    modified_date: 2023-10-25
  mitigations:
  - id: AML.M0000
    name: Limit Public Release of Information
case-studies:
- id: AML.CS0000
  name: Evasion of Deep Learning Detector for Malware C&C Traffic
  object-type: case-study
  summary: The Palo Alto Networks Security AI research team tested a deep learning model.
  incident-date: 2020-01-01
  incident-date-granularity: YEAR
  target: Palo Alto Networks malware detection system
  actor: Palo Alto Networks AI Research Team
  case-study-type: exercise
"""


class TestAtlasScraper(unittest.TestCase):

    def setUp(self):
        self.scraper = AtlasScraper(ref="v2026.11")
        self.records = self.scraper.parse(yaml.safe_load(RECORDED_YAML), "v2026.11")
        self.by_id = {r["threat_id"]: r for r in self.records}

    def test_techniques_and_case_studies_only(self):
        self.assertEqual(sorted(self.by_id), ["ATLAS-AML.CS0000", "ATLAS-AML.T0051", "ATLAS-AML.T0051.000"])
        self.assertEqual(self.scraper.version, "5.6.0")

    def test_technique_fields(self):
        t = self.by_id["ATLAS-AML.T0051"]
        self.assertEqual(t["item_type"], "technique")
        self.assertEqual(t["source"], "MITRE ATLAS")
        self.assertEqual(t["severity_source"], "not_applicable")
        self.assertEqual(t["severity"], "unknown")
        self.assertEqual(t["published"], "2023-10-25")
        self.assertEqual(t["url"], "https://atlas.mitre.org/techniques/AML.T0051")
        self.assertEqual(t["atlas_release"], "v2026.11")

    def test_case_study_fields(self):
        cs = self.by_id["ATLAS-AML.CS0000"]
        self.assertEqual(cs["item_type"], "incident")
        self.assertEqual(cs["published"], "2020-01-01")
        self.assertEqual(cs["published_granularity"], "year")
        self.assertIn("deep learning model", cs["description"])
        self.assertEqual(cs["url"], "https://atlas.mitre.org/studies/AML.CS0000")

    @patch("scrapers.atlas_scraper.requests.get")
    def test_fetch_uses_pinned_release_and_limit(self, mock_get):
        resp = MagicMock(status_code=200, text=RECORDED_YAML)
        resp.raise_for_status = MagicMock()
        mock_get.return_value = resp
        data = AtlasScraper(ref="v2026.11").fetch(limit=1)
        # the limit applies per kind: one technique and one case study
        self.assertEqual([r["threat_id"] for r in data], ["ATLAS-AML.T0051", "ATLAS-AML.CS0000"])
        self.assertIn("/v2026.11/dist/ATLAS.yaml", mock_get.call_args.args[0])

    @patch("scrapers.atlas_scraper.requests.get")
    def test_latest_ref_falls_back_to_main(self, mock_get):
        mock_get.side_effect = ConnectionError("offline")
        self.assertEqual(AtlasScraper().latest_ref(), "main")


if __name__ == "__main__":
    unittest.main()
