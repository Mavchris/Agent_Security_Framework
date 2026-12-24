"""
Tests for the rewritten NVD scraper (Vague D1 part 2bis): AI keyword
search, 120-day publication windows, pagination, rate limiting, API key
from the environment, incremental state. Mocked HTTP only - no network.
"""

import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from scrapers.nvd_scraper import MAX_WINDOW_DAYS, NVDScraper


def _nvd_vuln(cve_id, published="2026-11-01T10:00:00.000", score=9.8):
    return {"cve": {
        "id": cve_id, "published": published,
        "descriptions": [{"lang": "en", "value": f"{cve_id} affects an LLM serving framework."}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": score, "baseSeverity": "CRITICAL" if score >= 9 else "HIGH"}}]},
    }}


def _page(vulns, total=None, start=0, per_page=2000):
    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = {"vulnerabilities": vulns, "totalResults": len(vulns) if total is None else total,
                              "startIndex": start, "resultsPerPage": per_page}
    resp.raise_for_status = MagicMock()
    return resp


class TestNVDScraper(unittest.TestCase):

    NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state = os.path.join(self.tmp, "nvd_state.json")
        self.sleeps = []

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _scraper(self, api_key=""):
        return NVDScraper(state_file=self.state, api_key=api_key, sleep=self.sleeps.append,
                          now=lambda: self.NOW)

    def test_windows_never_exceed_120_days(self):
        start = self.NOW - timedelta(days=300)
        wins = NVDScraper.windows(start, self.NOW)
        self.assertEqual(wins[0][0], start)
        self.assertEqual(wins[-1][1], self.NOW)
        for a, b in wins:
            self.assertLessEqual(b - a, timedelta(days=MAX_WINDOW_DAYS))
        for (a1, b1), (a2, b2) in zip(wins, wins[1:]):
            self.assertEqual(b1, a2)

    def test_cwe_and_cpe_kept(self):
        vuln = _nvd_vuln("CVE-2026-1234")
        vuln["cve"]["weaknesses"] = [
            {"source": "nvd@nist.gov", "description": [{"lang": "en", "value": "CWE-89"}]},
            {"source": "cna", "description": [{"lang": "en", "value": "NVD-CWE-noinfo"},
                                              {"lang": "en", "value": "CWE-20"}]}]
        vuln["cve"]["configurations"] = [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:langflow:langflow:*:*:*:*:*:*:*:*"},
            {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"}]}]}]
        t = self._scraper()._to_threat(vuln, "LLM")
        self.assertEqual(t["cwe_ids"], ["CWE-20", "CWE-89"])
        self.assertEqual(t["cpes"], ["cpe:2.3:a:langflow:langflow:*:*:*:*:*:*:*:*"])
        self.assertEqual(self._scraper()._to_threat(_nvd_vuln("CVE-2026-1"), "LLM")["cwe_ids"], [])

    def test_zero_score_none_kept_with_vector_and_label(self):
        # As NVD publishes CVE-2026-55611: GitHub CNA, secondary metric, 0.0 / NONE.
        vuln = _nvd_vuln("CVE-2026-55611")
        vuln["cve"]["metrics"] = {"cvssMetricV31": [{"type": "Secondary", "cvssData": {
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:N",
            "baseScore": 0.0, "baseSeverity": "NONE"}}]}
        t = self._scraper()._to_threat(vuln, "LLM")
        self.assertEqual((t["cvss_score"], t["severity"], t["severity_source"]), (0.0, "none", "cvss"))
        self.assertEqual((t["cvss_vector"], t["severity_label"]),
                         ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:N", "NONE"))
        plain = self._scraper()._to_threat(_nvd_vuln("CVE-2026-1"), "LLM")
        self.assertEqual((plain["severity_label"], plain["cvss_vector"]), ("CRITICAL", None))
        empty = _nvd_vuln("CVE-2026-2")
        empty["cve"]["metrics"] = {}
        t = self._scraper()._to_threat(empty, "LLM")
        self.assertEqual((t["severity"], t["severity_source"], t["severity_label"]), ("unknown", "unknown", None))

    @patch("scrapers.nvd_scraper.requests.get")
    def test_query_params_keyword_and_window(self, mock_get):
        mock_get.return_value = _page([_nvd_vuln("CVE-2026-1")])
        self._scraper().fetch_cves(keywords=["LLM", "large language model"])
        calls = [c.kwargs["params"] for c in mock_get.call_args_list]
        self.assertEqual([p["keywordSearch"] for p in calls], ["LLM", "large language model"])
        self.assertNotIn("keywordExactMatch", calls[0])
        self.assertIn("keywordExactMatch", calls[1])
        self.assertEqual(calls[0]["pubStartDate"], "2026-08-12T00:00:00.000")  # default 120-day lookback
        self.assertEqual(calls[0]["pubEndDate"], "2026-12-10T00:00:00.000")
        self.assertEqual(mock_get.call_args_list[0].kwargs["headers"], {})

    @patch("scrapers.nvd_scraper.requests.get")
    def test_pagination_dedup_and_parsing(self, mock_get):
        first = _page([_nvd_vuln("CVE-2026-1"), _nvd_vuln("CVE-2026-2", score=7.2)], total=3, per_page=2)
        second = _page([_nvd_vuln("CVE-2026-3")], total=3, start=2, per_page=2)
        again = _page([_nvd_vuln("CVE-2026-1")])  # second keyword returns a known CVE
        mock_get.side_effect = [first, second, again]
        data = self._scraper().fetch_cves(keywords=["LLM", "vLLM"])
        self.assertEqual([t["threat_id"] for t in data], ["NVD-CVE-2026-1", "NVD-CVE-2026-2", "NVD-CVE-2026-3"])
        self.assertEqual(mock_get.call_args_list[1].kwargs["params"]["startIndex"], 2)
        t = data[1]
        self.assertEqual((t["severity"], t["severity_source"], t["cvss_score"]), ("high", "cvss", 7.2))
        self.assertEqual(t["published"], "2026-11-01")
        self.assertEqual(t["cve_aliases"], ["CVE-2026-2"])

    @patch("scrapers.nvd_scraper.requests.get")
    def test_rate_limit_spacing_and_api_key(self, mock_get):
        mock_get.return_value = _page([])
        self._scraper().fetch_cves(keywords=["a", "b", "c"])
        self.assertEqual(self.sleeps, [6.0, 6.0])  # between requests, not before the first
        self.sleeps.clear()
        os.remove(self.state)  # the first run advanced the state to "now"
        self._scraper(api_key="test-key").fetch_cves(keywords=["a", "b"])
        self.assertEqual(self.sleeps, [0.6])
        self.assertEqual(mock_get.call_args_list[-1].kwargs["headers"], {"apiKey": "test-key"})

    def test_api_key_read_from_environment(self):
        with patch.dict(os.environ, {"NVD_API_KEY": "from-env"}):
            self.assertEqual(NVDScraper(state_file=self.state).api_key, "from-env")

    @patch("scrapers.nvd_scraper.requests.get")
    def test_state_advances_only_on_complete_success(self, mock_get):
        mock_get.return_value = _page([_nvd_vuln("CVE-2026-1")])
        self._scraper().fetch_cves(keywords=["LLM"])
        with open(self.state, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["last_collected_until"], "2026-12-10T00:00:00.000")
        # next run starts where the last one stopped, minus the overlap that catches CVEs indexed late
        self.NOW = datetime(2026, 12, 20, tzinfo=timezone.utc)
        mock_get.reset_mock()
        self._scraper().fetch_cves(keywords=["LLM"])
        self.assertEqual(mock_get.call_args.kwargs["params"]["pubStartDate"], "2026-12-08T00:00:00.000")

    @patch("scrapers.nvd_scraper.requests.get")
    def test_error_or_truncation_keeps_state(self, mock_get):
        import requests
        mock_get.side_effect = requests.exceptions.HTTPError("400")
        scraper = self._scraper()
        scraper.fetch_cves(keywords=["LLM"])
        self.assertFalse(os.path.exists(self.state))
        self.assertEqual(scraper.error_count, 1)
        mock_get.side_effect = None
        mock_get.return_value = _page([_nvd_vuln("CVE-2026-1"), _nvd_vuln("CVE-2026-2")])
        scraper = self._scraper()
        data = scraper.fetch_cves(keywords=["LLM"], max_results=1)
        self.assertEqual(len(data), 1)
        self.assertTrue(scraper.truncated)
        self.assertFalse(os.path.exists(self.state))

    @patch("scrapers.nvd_scraper.requests.get")
    def test_rate_limited_response_is_retried(self, mock_get):
        limited = MagicMock(status_code=403)
        mock_get.side_effect = [limited, _page([_nvd_vuln("CVE-2026-1")])]
        with patch("core.retry.time.sleep"):
            data = self._scraper().fetch_cves(keywords=["LLM"])
        self.assertEqual(len(data), 1)
        self.assertEqual(mock_get.call_count, 2)


if __name__ == "__main__":
    unittest.main()


class TestNVDSinceAndStats(unittest.TestCase):

    NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state = os.path.join(self.tmp, "nvd_state.json")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @patch("scrapers.nvd_scraper.requests.get")
    def test_since_overrides_state_and_is_split_in_windows(self, mock_get):
        mock_get.return_value = _page([])
        scraper = NVDScraper(state_file=self.state, api_key="", sleep=lambda s: None, now=lambda: self.NOW)
        scraper.fetch_cves(keywords=["LLM"], since=datetime(2023, 1, 1, tzinfo=timezone.utc))
        starts = [c.kwargs["params"]["pubStartDate"] for c in mock_get.call_args_list]
        self.assertEqual(starts[0], "2023-01-01T00:00:00.000")
        self.assertEqual(len(starts), len(NVDScraper.windows(datetime(2023, 1, 1, tzinfo=timezone.utc), self.NOW)))
        self.assertGreater(len(starts), 10)

    @patch("scrapers.nvd_scraper.requests.get")
    def test_keyword_stats(self, mock_get):
        mock_get.side_effect = [_page([_nvd_vuln("CVE-2026-1"), _nvd_vuln("CVE-2026-2")]),
                                _page([_nvd_vuln("CVE-2026-2")])]
        scraper = NVDScraper(state_file=self.state, api_key="", sleep=lambda s: None, now=lambda: self.NOW)
        scraper.fetch_cves(keywords=["LLM", "chatbot"])
        self.assertEqual(scraper.keyword_stats["LLM"]["reported"], 2)
        self.assertEqual(scraper.keyword_stats["LLM"]["new"], 2)
        self.assertEqual(scraper.keyword_stats["chatbot"], {"reported": 1, "new": 0, "cves": ["NVD-CVE-2026-2"]})
