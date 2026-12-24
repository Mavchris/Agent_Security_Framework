"""EUVD search paging (scrapers/euvd_scraper.py): 100 items a page, newest
first, a configurable limit per query. No network: _get is replaced."""

import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scrapers import euvd_scraper as E  # noqa: E402


def item(n):
    return {"id": f"EUVD-2026-{n}", "description": f"prompt injection flaw {n}", "baseScore": 7.5,
            "aliases": f"CVE-2026-{n}", "datePublished": "Aug 31, 2026, 5:56:17 PM"}


class FakeApi:
    """A search with `total` results, served PAGE_SIZE (100) at most per page,
    page p at offset p * size, like the live API."""

    def __init__(self, totals):
        self.totals = totals
        self.calls = []

    def __call__(self, query, size, page=0):
        self.calls.append((query, size, page))
        size = min(size, 100)
        total = self.totals[query]
        start = page * size
        ids = range(start, min(start + size, total))
        r = MagicMock()
        r.json.return_value = {"items": [item(hash(query) % 1000 * 10000 + i) for i in ids], "total": total}
        return r


class TestEuvdPaging(unittest.TestCase):
    def fetch(self, totals, **kw):
        s = E.EUVDScraper()
        api = FakeApi(totals)
        s._get = api
        with patch("core.retry.time.sleep"):
            data = s.fetch_vulnerabilities(queries=list(totals), **kw)
        return s, api, data

    def test_reads_every_page_up_to_the_total(self):
        s, api, data = self.fetch({"prompt injection": 280})
        self.assertEqual(len(data), 280)
        self.assertEqual(api.calls, [("prompt injection", 100, 0), ("prompt injection", 100, 1),
                                     ("prompt injection", 100, 2)])
        self.assertEqual(s.truncated, {})
        self.assertEqual(s.query_stats["prompt injection"], {"read": 280, "total": 280, "new": 280})

    def test_limit_stops_and_says_so(self):
        s, api, data = self.fetch({"AI agent vulnerability": 2082}, max_per_query=250)
        self.assertEqual(len(data), 250)
        # always full pages, so the offsets stay page * 100; the third page is trimmed
        self.assertEqual([c[1:] for c in api.calls], [(100, 0), (100, 1), (100, 2)])
        self.assertEqual(s.truncated, {"AI agent vulnerability": {"read": 250, "total": 2082}})
        self.assertEqual(len({t["threat_id"] for t in data}), 250)

    def test_default_limit_and_environment(self):
        self.assertEqual(E.DEFAULT_MAX_PER_QUERY, 1000)
        with patch.dict(os.environ, {"ASIF_EUVD_MAX_PER_QUERY": "120"}):
            s, api, data = self.fetch({"q": 1000})
        self.assertEqual(len(data), 120)
        with patch.dict(os.environ, {"ASIF_EUVD_MAX_PER_QUERY": "not a number"}):
            self.assertEqual(E.max_per_query_default(), 1000)
        s, api, data = self.fetch({"q": 2000})
        self.assertEqual(len(data), 1000)

    def test_small_query_one_page_and_duplicates_across_queries_once(self):
        s = E.EUVDScraper()
        calls = []

        def get(query, size, page=0):
            calls.append((query, page))
            r = MagicMock()
            r.json.return_value = {"items": [item(1), item(2)], "total": 2}
            return r
        s._get = get
        data = s.fetch_vulnerabilities(queries=["LLM security", "large language model"])
        self.assertEqual(len(data), 2)
        self.assertEqual(calls, [("LLM security", 0), ("large language model", 0)])

    def test_failed_page_keeps_what_was_read(self):
        s = E.EUVDScraper()
        api = FakeApi({"q": 300})

        def get(query, size, page=0):
            if page == 1:
                raise RuntimeError("503")
            return api(query, size, page)
        s._get = get
        with patch("core.retry.time.sleep"):
            data = s.fetch_vulnerabilities(queries=["q"])
        self.assertEqual(len(data), 100)
        self.assertEqual(s.error_count, 1)

    def test_pipeline_passes_the_limit(self):
        import inspect
        from pipeline import process
        self.assertIn("euvd_max_per_query", inspect.signature(process.run_pipeline).parameters)
        src = inspect.getsource(process)
        self.assertIn("fetch_vulnerabilities(max_per_query=euvd_max_per_query)", src)
        self.assertIn("--euvd-max-per-query", src)


if __name__ == "__main__":
    unittest.main()


class TestDefaultQueries(unittest.TestCase):
    """The default search terms are the measured, precise ones (2026-12-24):
    the broad "AI agent vulnerability" (17 % relevant) is gone."""

    def test_broad_query_removed_and_precise_ones_used(self):
        self.assertNotIn("AI agent vulnerability", E.DEFAULT_QUERIES)
        self.assertNotIn("AI agent", E.DEFAULT_QUERIES)
        for q in ("prompt injection", "LLM", "agentic", "MCP server", "Model Context Protocol"):
            self.assertIn(q, E.DEFAULT_QUERIES)
        self.assertEqual(len(set(E.DEFAULT_QUERIES)), len(E.DEFAULT_QUERIES))

    def test_fetch_uses_the_default_queries(self):
        s = E.EUVDScraper()
        s._get = api = FakeApi({q: 0 for q in E.DEFAULT_QUERIES})
        with patch("core.retry.time.sleep"):
            s.fetch_vulnerabilities()
        self.assertEqual([c[0] for c in api.calls], list(E.DEFAULT_QUERIES))
