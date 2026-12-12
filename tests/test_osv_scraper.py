"""
Tests for scrapers/osv_scraper.py and the listed-package relevance signal -
recorded-shape OSV answers, no network.
"""

import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import MagicMock

import requests

from core.relevance import assess_relevance
from scrapers.osv_scraper import OSVScraper, compute_cvss, pick_vector

V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


def _aff(name, eco="PyPI"):
    return {"package": {"name": name, "ecosystem": eco}}


GHSA = {"id": "GHSA-aaaa-bbbb-cccc", "summary": "LLMMathChain allows code execution",
        "details": "Prompt injection leads to exec.", "aliases": ["CVE-2023-29374", "PYSEC-2023-18"],
        "published": "2023-04-05T00:00:00Z", "modified": "2024-01-01T00:00:00Z",
        "severity": [{"type": "CVSS_V3", "score": V31}],
        "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-94", "CWE-74"]},
        "affected": [_aff("langchain"), _aff("langchain-core")]}
PYSEC = {"id": "PYSEC-2023-18", "summary": "same", "aliases": ["CVE-2023-29374", "GHSA-aaaa-bbbb-cccc"],
         "published": "2023-04-05T00:00:00Z", "affected": [_aff("langchain")]}
OLD = {"id": "GHSA-oooo-oooo-oooo", "summary": "old", "published": "2022-05-01T00:00:00Z",
       "affected": [_aff("langchain")]}
WITHDRAWN = {"id": "GHSA-wwww-wwww-wwww", "summary": "w", "published": "2024-05-01T00:00:00Z",
             "withdrawn": "2024-06-01T00:00:00Z", "affected": [_aff("langchain")]}
LABEL_ONLY = {"id": "GHSA-llll-llll-llll", "summary": "no vector", "published": "2024-05-01T00:00:00Z",
              "database_specific": {"severity": "MODERATE"}, "affected": [_aff("langchain-core")]}
OTHER_PKG = {"id": "GHSA-xxxx-xxxx-xxxx", "summary": "affects another package only",
             "published": "2024-05-01T00:00:00Z", "affected": [_aff("requests")]}

ANSWERS = {"langchain": [GHSA, PYSEC, OLD, WITHDRAWN], "langchain-core": [GHSA, LABEL_ONLY, OTHER_PKG]}


def _post(url, json=None, timeout=None):
    r = MagicMock()
    r.raise_for_status = MagicMock()
    r.json.return_value = {"vulns": ANSWERS[json["package"]["name"]]}
    return r


class TestOSVScraper(unittest.TestCase):

    def setUp(self):
        pkgs = [{"name": "langchain", "ecosystem": "PyPI"}, {"name": "langchain-core", "ecosystem": "PyPI"}]
        self.s = OSVScraper(packages=pkgs, since="2023-01-01", pause=0, post=_post, log_dir=None)
        self.rows = {r["threat_id"]: r for r in self.s.fetch()}

    def test_one_row_per_advisory_with_all_listed_packages(self):
        self.assertEqual(sorted(self.rows), ["GHSA-aaaa-bbbb-cccc", "GHSA-llll-llll-llll"])
        self.assertEqual(self.rows["GHSA-aaaa-bbbb-cccc"]["affected_packages"],
                         ["PyPI/langchain", "PyPI/langchain-core"])

    def test_skips_are_counted(self):
        self.assertEqual(self.s.stats["non_ghsa_alias_of_collected_ghsa"], ["PYSEC-2023-18"])
        self.assertEqual(self.s.stats["skipped"],
                         {"before_window": 1, "withdrawn": 1, "not_affecting_listed_package": 1,
                          "unknown_date_cve_before_window_or_no_cve": 0})

    def test_vector_score_and_label(self):
        g = self.rows["GHSA-aaaa-bbbb-cccc"]
        self.assertEqual((g["cvss_vector"], g["cvss_score"], g["severity"], g["severity_source"],
                          g["severity_label"]), (V31, 9.8, "critical", "cvss_computed", "CRITICAL"))
        self.assertEqual(g["source"], "GHSA")
        self.assertEqual(g["url"], "https://github.com/advisories/GHSA-aaaa-bbbb-cccc")
        self.assertIn("CVE-2023-29374", g["cve_aliases"])

    def test_cwe_ids_are_kept(self):
        self.assertEqual(self.rows["GHSA-aaaa-bbbb-cccc"]["cwe_ids"], ["CWE-74", "CWE-94"])
        self.assertEqual(self.rows["GHSA-llll-llll-llll"]["cwe_ids"], [])   # looked up, none published

    def test_label_only_is_vendor(self):
        r = self.rows["GHSA-llll-llll-llll"]
        self.assertEqual((r["cvss_score"], r["severity"], r["severity_source"]), (None, "medium", "vendor"))

    def test_limit_per_package(self):
        s = OSVScraper(packages=[{"name": "langchain", "ecosystem": "PyPI"}], pause=0, post=_post, log_dir=None)
        self.assertEqual(len(s.fetch(limit=1)), 1)

    def test_cvss_v4_preferred_and_computed(self):
        rec = {"severity": [{"type": "CVSS_V3", "score": V31}, {"type": "CVSS_V4", "score": V40}]}
        self.assertEqual(pick_vector(rec), V40)
        self.assertEqual(compute_cvss(V40), (9.3, "critical"))
        self.assertEqual(compute_cvss("garbage"), (None, None))


REPUB_KNOWN = {"id": "PYSEC-2026-441", "summary": "OOB read", "aliases": ["CVE-2022-46741"],
               "published": "2026-06-29T00:00:00Z", "severity": [{"type": "CVSS_V3", "score": V31}],
               "affected": [_aff("paddlepaddle")]}
REPUB_UNKNOWN_NEW = {"id": "PYSEC-2026-900", "summary": "x", "aliases": ["CVE-2024-1111"],
                     "published": "2026-07-01T00:00:00Z", "affected": [_aff("paddlepaddle")]}
REPUB_UNKNOWN_OLD = {"id": "PYSEC-2026-901", "summary": "y", "aliases": ["CVE-2021-2222"],
                     "published": "2026-07-01T00:00:00Z", "affected": [_aff("paddlepaddle")]}
TWIN_OUT_OF_WINDOW = {"id": "PYSEC-2026-902", "summary": "z", "aliases": ["GHSA-zzzz-zzzz-zzzz"],
                      "published": "2026-07-01T00:00:00Z", "affected": [_aff("paddlepaddle")]}
GHSA_OLD_TWIN = {"id": "GHSA-zzzz-zzzz-zzzz", "summary": "old", "published": "2021-01-01T00:00:00Z",
                 "affected": [_aff("paddlepaddle")]}
ORIGINAL_NO_ALIAS = {"id": "GO-2026-6911", "summary": "original Go report", "published": "2026-11-05T00:00:00Z",
                     "affected": [_aff("paddlepaddle")]}
MAL = {"id": "MAL-2026-3000", "summary": "Malicious code in paddlepaddle (PyPI)", "published": "2026-04-22T00:00:00Z",
       "severity": [{"type": "CVSS_V3", "score": V31}], "affected": [_aff("paddlepaddle")]}


class TestRealDates(unittest.TestCase):

    def setUp(self):
        answers = [REPUB_KNOWN, REPUB_UNKNOWN_NEW, REPUB_UNKNOWN_OLD, TWIN_OUT_OF_WINDOW, GHSA_OLD_TWIN, MAL,
                   ORIGINAL_NO_ALIAS]
        post = lambda url, json=None, timeout=None: MagicMock(
            raise_for_status=MagicMock(), json=MagicMock(return_value={"vulns": answers}))
        self.s = OSVScraper(packages=[{"name": "paddlepaddle", "ecosystem": "PyPI"}], pause=0, post=post,
                            nvd_dates={"CVE-2022-46741": "2023-02-20"}, log_dir=None)
        self.rows = {r["threat_id"]: r for r in self.s.fetch()}

    def test_republished_record_takes_the_nvd_date(self):
        r = self.rows["PYSEC-2026-441"]
        self.assertEqual((r["published"], r["published_from"], r["osv_published"][:10]),
                         ("2023-02-20", "nvd_alias", "2026-06-29"))

    def test_unknown_date_is_unknown_not_the_republication(self):
        r = self.rows["PYSEC-2026-900"]
        self.assertEqual((r["published"], r["published_granularity"]), (None, "unknown"))

    def test_window_on_real_date(self):
        self.assertNotIn("PYSEC-2026-901", self.rows)   # CVE-2021, real date unknown: left out
        self.assertEqual(self.s.stats["skipped"]["unknown_date_cve_before_window_or_no_cve"], 1)

    def test_twin_ghsa_outside_window_still_removes_the_copy(self):
        self.assertNotIn("PYSEC-2026-902", self.rows)
        self.assertNotIn("GHSA-zzzz-zzzz-zzzz", self.rows)

    def test_record_without_alias_keeps_its_own_date(self):
        r = self.rows["GO-2026-6911"]
        self.assertEqual((r["published"], r["published_from"]), ("2026-11-05", "own_no_alias"))

    def test_mal_is_an_incident_without_severity(self):
        r = self.rows["MAL-2026-3000"]
        self.assertEqual((r["item_type"], r["severity"], r["severity_source"], r["cvss_score"], r["published"]),
                         ("incident", "unknown", "not_applicable", None, "2026-04-22"))


class TestTrial(unittest.TestCase):

    def test_trial_failure_aborts_and_is_logged(self):
        tmp = tempfile.mkdtemp()
        try:
            def post(url, json=None, timeout=None):
                raise requests.ConnectionError("down")
            s = OSVScraper(packages=[{"name": "a", "ecosystem": "PyPI"}, {"name": "b", "ecosystem": "PyPI"}],
                           pause=0, post=post, log_dir=tmp)
            with self.assertRaises(RuntimeError):
                s.fetch(trial=3)
            with open(s.log_path, encoding="utf-8") as f:
                log = json.load(f)
            self.assertEqual(log["status"], "aborted_after_trial")
            self.assertEqual(log["trial"][0]["package"], "PyPI/a")
        finally:
            shutil.rmtree(tmp)


class TestPackageSignal(unittest.TestCase):

    def test_listed_package_is_a_trusted_signal(self):
        t = {"source": "GHSA", "title": "Path traversal", "description": "A path traversal.",
             "detection_keywords": '["GHSA-1", "pkg:PyPI/gradio"]'}
        relevant, reason = assess_relevance(t)
        self.assertTrue(relevant)
        self.assertIn("listed AI package PyPI/gradio", reason)

    def test_unlisted_package_or_other_source_is_not(self):
        t = {"source": "GHSA", "title": "Path traversal", "description": "x",
             "detection_keywords": ["pkg:PyPI/requests"]}
        self.assertFalse(assess_relevance(t)[0])
        t = {"source": "NVD", "title": "Path traversal", "description": "x",
             "detection_keywords": ["pkg:PyPI/gradio"]}
        self.assertFalse(assess_relevance(t)[0])


if __name__ == "__main__":
    unittest.main()
