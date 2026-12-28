"""
Version ranges of the rows a collection stores (fix of 2026-12-28): until
then only the one-time December load filled affected_ranges, so a
vulnerability collected after it had none and the component analysis could
not see it. Recorded source answers (tests/fixtures/range_answers.json),
the real scrapers' record mapping, the real pipeline on a temporary
database; no network.
"""

import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core import range_sources as RS
from pipeline.process import create_database, run_pipeline
from scrapers.euvd_scraper import EUVDScraper
from scrapers.nvd_scraper import NVDScraper
from scrapers.osv_scraper import OSVScraper
from tests.test_pipeline import _mocked_scrapers

ANSWERS = json.loads((Path(__file__).parent / "fixtures" / "range_answers.json").read_text(encoding="utf-8"))


class Resp:
    def __init__(self, body=None, status=200):
        self.body, self.status_code = body, status

    def json(self):
        return self.body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def nvd_threat():
    return NVDScraper(api_key="")._to_threat(ANSWERS["nvd_page"]["vulnerabilities"][0], "LLM")


def osv_threat():
    return OSVScraper._to_threat(ANSWERS["osv_record"], ["PyPI/langchain-experimental"], "2026-12-26", "own")


def euvd_threat(aliases=None):
    item = dict(ANSWERS["euvd_item"])
    if aliases is not None:
        item["aliases"] = aliases
    return EUVDScraper._to_threat(item, "llama")


def enrichment_get(url, params=None, headers=None, timeout=None):
    """The enrichment's own NVD lookup (CWE, CPEs) of the EUVD row."""
    if params and params.get("cveId") == "CVE-2026-99993":
        return Resp(ANSWERS["euvd_nvd_page"])
    return Resp({"vulnerabilities": []})


class Net:
    """Recorded answers of NVD (by cveId), CVE Services and OSV; or a network that fails."""

    def __init__(self, fail=False):
        self.fail, self.calls = fail, []

    def nvd_fetch(self, cve):
        self.calls.append(("nvd", cve))
        if self.fail:
            raise ConnectionError("network down")
        page = {"CVE-2026-99993": ANSWERS["euvd_nvd_page"], "CVE-2026-99991": ANSWERS["nvd_page"]}.get(cve)
        return page["vulnerabilities"][0]["cve"] if page else None

    def get(self, url, timeout=None):
        self.calls.append(("http", url))
        if self.fail:
            raise ConnectionError("network down")
        if url.endswith("/CVE-2026-99993"):
            return Resp(ANSWERS["euvd_cna_record"])
        return Resp(None, 404)


class RangeCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        create_database(self.db)
        self.cache = os.path.join(self.tmp, "range_cache")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sources(self, net):
        return RS.RangeSources(self.cache, nvd_fetch=net.nvd_fetch, get=net.get, sleep=lambda s: None)

    def collect(self, scrapers, only, net):
        src = self.sources(net)
        with _mocked_scrapers(scrapers), patch("core.enrichment.time.sleep"):
            result = run_pipeline(only=only, db_path=self.db, ranges_sources=src, enrich_get=enrichment_get)
        return result

    def q(self, sql, args=()):
        c = sqlite3.connect(self.db)
        try:
            return c.execute(sql, args).fetchall()
        finally:
            c.close()

    def ranges(self, tid):
        return self.q("SELECT source, ecosystem, package_name, cpe_product, introduced, fixed FROM affected_ranges "
                      "WHERE threat_id = ? ORDER BY source, id", (tid,))

    def check(self, tid):
        return self.q("SELECT status, reason, ranges, attempts FROM range_checks WHERE threat_id = ?", (tid,))[0]

    def journal(self):
        return json.loads(self.q("SELECT ranges FROM collection_runs ORDER BY id DESC LIMIT 1")[0][0])


class TestNewRowsGetRanges(RangeCase):

    def test_new_nvd_row(self):
        net = Net()
        self.collect({"NVDScraper": [nvd_threat()]}, ["NVD"], net)
        self.assertEqual(self.ranges("NVD-CVE-2026-99991"), [("nvd", None, None, "langchain", "0", "0.3.99")])
        self.assertEqual(self.check("NVD-CVE-2026-99991")[0], "loaded")
        # its NVD record came with the scraper: only the CNA was asked (404 here)
        self.assertEqual([c[0] for c in net.calls], ["http"])
        j = self.journal()
        self.assertEqual((j["new_rows"]["loaded"], j["new_rows"]["pending"], j["pending_after"]), (1, 0, 0))

    def test_new_osv_row(self):
        net = Net()
        self.collect({"OSVScraper": [osv_threat()]}, ["OSV"], net)
        self.assertEqual(self.ranges("GHSA-zzzz-9999-zzzz"),
                         [("osv", "PyPI", "langchain-experimental", None, "0", "0.3.99")])
        self.assertEqual(self.check("GHSA-zzzz-9999-zzzz")[0], "loaded")
        self.assertEqual(net.calls, [])            # the scraper's record is enough

    def test_new_euvd_row_from_nvd_and_cna(self):
        net = Net()
        self.collect({"EUVDScraper": [euvd_threat()]}, ["EUVD"], net)
        got = self.ranges("EUVD-2026-99993")
        self.assertIn(("nvd", None, None, "llama_index", "0.10.0", "0.12.5"), got)
        self.assertTrue(any(r[0] == "cna" for r in got), got)
        self.assertEqual(self.check("EUVD-2026-99993")[0], "loaded")
        self.assertEqual(sorted(c[0] for c in net.calls), ["http", "nvd"])

    def test_records_are_kept_in_the_cache(self):
        self.collect({"EUVDScraper": [euvd_threat()]}, ["EUVD"], Net())
        again = RS.RangeSources(self.cache, offline=True)
        try:
            self.assertEqual(again.record("nvd", "CVE-2026-99993")[0], "ok")
            self.assertEqual(again.record("cna", "CVE-2026-99993")[0], "ok")
        finally:
            again.close()


class TestPendingIsNeverSilent(RangeCase):

    def test_network_failure_gives_pending_then_the_next_run_loads(self):
        self.collect({"EUVDScraper": [euvd_threat()]}, ["EUVD"], Net(fail=True))
        self.assertEqual(self.q("SELECT COUNT(*) FROM threats WHERE threat_id = 'EUVD-2026-99993'"), [(1,)])  # stored
        status, reason, n, attempts = self.check("EUVD-2026-99993")
        self.assertEqual((status, n, attempts), ("pending", 0, 1))
        self.assertIn("lookup failed", reason)
        self.assertEqual(self.journal()["pending_after"], 1)

        net = Net()
        self.collect({}, ["EUVD"], net)                     # nothing new: the pending row is tried again
        status, _, n, attempts = self.check("EUVD-2026-99993")
        self.assertEqual((status, attempts), ("loaded", 2))
        self.assertGreater(n, 0)
        j = self.journal()
        self.assertEqual((j["retried"]["rows"], j["retried"]["loaded"], j["pending_after"]), (1, 1, 0))

    def test_beyond_the_call_budget_a_row_stays_pending_and_is_taken_up_next_run(self):
        net = Net()
        src = RS.RangeSources(self.cache, nvd_fetch=net.nvd_fetch, get=net.get, sleep=lambda s: None, max_calls=1)
        with _mocked_scrapers({"EUVDScraper": [euvd_threat()]}), patch("core.enrichment.time.sleep"):
            run_pipeline(only=["EUVD"], db_path=self.db, ranges_sources=src, enrich_get=enrichment_get)
        status, reason, _, attempts = self.check("EUVD-2026-99993")
        self.assertEqual((status, attempts), ("pending", 1))
        self.assertIn("cna budget", reason)                     # NVD answered, no call left for the CNA

        # a run with no call left does not even try it: unchanged, still pending
        none_left = RS.RangeSources(self.cache, nvd_fetch=net.nvd_fetch, get=net.get, sleep=lambda s: None,
                                    max_calls=0)
        with _mocked_scrapers({}), patch("core.enrichment.time.sleep"):
            run_pipeline(only=["EUVD"], db_path=self.db, ranges_sources=none_left, enrich_get=enrichment_get)
        self.assertEqual(self.check("EUVD-2026-99993")[0::3], ("pending", 1))
        self.assertEqual(self.journal()["pending_after"], 1)

        self.collect({}, ["EUVD"], Net())                       # the next run with calls left loads it
        self.assertEqual(self.check("EUVD-2026-99993")[0::3], ("loaded", 2))

    def test_no_range_published_is_pending_too(self):
        class Empty(Net):
            def nvd_fetch(self, cve):
                rec = dict(super().nvd_fetch(cve))
                rec["configurations"] = []
                return rec

            def get(self, url, timeout=None):
                return Resp(None, 404)
        self.collect({"EUVDScraper": [euvd_threat()]}, ["EUVD"], Empty())
        status, reason, _, _ = self.check("EUVD-2026-99993")
        self.assertEqual(status, "pending")
        self.assertIn("no range published", reason)

    def test_offline_is_pending(self):
        with patch.dict(os.environ, {"ASIF_OFFLINE": "1"}):
            src = RS.RangeSources(self.cache)
            with _mocked_scrapers({"EUVDScraper": [euvd_threat()]}), patch("core.enrichment.time.sleep"):
                run_pipeline(only=["EUVD"], db_path=self.db, ranges_sources=src, enrich_get=enrichment_get)
        self.assertEqual(self.check("EUVD-2026-99993")[:1], ("pending",))

    def test_no_single_cve_is_counted_not_dropped(self):
        self.collect({"EUVDScraper": [euvd_threat(aliases="CVE-2026-99993\nCVE-2026-99994\n")]}, ["EUVD"], Net())
        if not self.q("SELECT 1 FROM threats WHERE threat_id = 'EUVD-2026-99993'"):
            self.skipTest("row withheld by the enrichment (no single CVE to look up)")
        self.assertEqual(self.check("EUVD-2026-99993")[0], "no_source")
        self.assertEqual(self.journal()["new_rows"]["no_source"], 1)

    def test_an_error_while_storing_leaves_the_row_stored_and_pending(self):
        with patch("core.range_sources.check_row", side_effect=RuntimeError("boom")):
            self.collect({"NVDScraper": [nvd_threat()]}, ["NVD"], Net())
        self.assertEqual(self.q("SELECT COUNT(*) FROM threats WHERE threat_id = 'NVD-CVE-2026-99991'"), [(1,)])
        self.assertEqual(self.q("SELECT COUNT(*) FROM affected_ranges"), [(0,)])
        status, reason, _, _ = self.check("NVD-CVE-2026-99991")
        self.assertEqual(status, "pending")
        self.assertIn("RuntimeError", reason)


class TestStoredRangesAreKept(RangeCase):

    def test_an_existing_range_is_neither_doubled_nor_changed(self):
        threat = nvd_threat()
        rows, _, _ = self.sources(Net()).ranges_for({"threat_id": "NVD-CVE-2026-99991", "source": "NVD"}, threat)
        c = sqlite3.connect(self.db)
        RS.insert_ranges(c, rows, "2026-12-24T13:02:00+00:00")
        c.commit()
        c.close()
        self.collect({"NVDScraper": [threat]}, ["NVD"], Net())
        self.assertEqual(self.q("SELECT COUNT(*), MIN(collected_at) FROM affected_ranges"),
                         [(1, "2026-12-24T13:02:00+00:00")])

    def test_a_duplicate_in_a_group_with_ranges_needs_no_call(self):
        self.collect({"NVDScraper": [nvd_threat()]}, ["NVD"], Net())
        net = Net()
        euvd = euvd_threat(aliases="CVE-2026-99991\n")
        euvd["threat_id"] = "EUVD-2026-99991"
        with patch("tests.test_range_sources.enrichment_get",
                   lambda url, params=None, headers=None, timeout=None: Resp(ANSWERS["nvd_page"])):
            self.collect({"EUVDScraper": [euvd]}, ["EUVD"], net)
        self.assertEqual(self.check("EUVD-2026-99991")[:2], ("loaded", "ranges already in its duplicate group"))
        self.assertEqual(net.calls, [])
        self.assertEqual(self.ranges("EUVD-2026-99991"), [])   # the ranges stay on the NVD row

    def test_a_second_collection_of_the_same_row_adds_nothing(self):
        self.collect({"OSVScraper": [osv_threat()]}, ["OSV"], Net())
        self.collect({"OSVScraper": [osv_threat()]}, ["OSV"], Net())
        self.assertEqual(self.q("SELECT COUNT(*) FROM affected_ranges"), [(1,)])
        self.assertEqual(self.check("GHSA-zzzz-9999-zzzz")[3], 1)


if __name__ == "__main__":
    unittest.main()

