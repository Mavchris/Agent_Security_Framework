"""Enrichment of new rows at collection time (core.enrichment, wired into
pipeline/process.py): CWE, product, two-axis classification - no network
(fake get, or ASIF_OFFLINE set by tests/conftest.py)."""

import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock

from core.enrichment import Lookups, cve_of, enrich_rows


def _resp(payload, status=200):
    r = MagicMock(status_code=status)
    r.json.return_value = payload
    r.raise_for_status = MagicMock()
    return r


NVD = {"CVE-2026-0003": {"cwes": ["CWE-918"], "cpes": []},
       "CVE-2026-0004": {"cwes": ["CWE-79"], "cpes": ["cpe:2.3:a:acme:chat:*:*:*:*:*:*:*:*"]}}
CNA = {"CVE-2026-0003": [{"vendor": "acme", "product": "fetcher"}], "CVE-2026-0001": [{"vendor": "n/a", "product": "x"}]}


def fake_get(url, params=None, headers=None, timeout=None):
    if "nvd.nist.gov" in url:
        cve = params["cveId"]
        if cve not in NVD:
            return _resp({"vulnerabilities": []})
        weak = [{"description": [{"value": c}]} for c in NVD[cve]["cwes"]]
        conf = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": c} for c in NVD[cve]["cpes"]]}]}]
        return _resp({"vulnerabilities": [{"cve": {"weaknesses": weak, "configurations": conf}}]})
    cve = url.rsplit("/", 1)[1]
    return _resp({"containers": {"cna": {"affected": CNA[cve]}}}) if cve in CNA else _resp({}, 404)


class EnrichTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        from pipeline.process import create_database
        from core.data_quality import ensure_columns
        create_database(self.db)
        self.conn = sqlite3.connect(self.db)
        ensure_columns(self.conn)
        rows = [
            # NVD row from the scraper: CWE and CPEs already given
            ("NVD-CVE-2026-0001", "NVD", "SQL injection in the chat", '["CWE-89"]', None, None, 0, None),
            # EUVD: CWE through its CVE alias, no CPE -> CNA fallback
            ("EUVD-2026-1", "EUVD", "Server fetches attacker URLs", None, '["EUVD-2026-1","CVE-2026-0003"]', None, 0, None),
            # GHSA: package already stored, no network
            ("GHSA-aaaa-bbbb-cccc", "GHSA", "unsafe pickle of model checkpoints", '["CWE-502"]', None,
             '["pkg:PyPI/torchx"]', 0, None),
            ("CVE-2024-1001", "CVE", "synthetic", None, None, None, 1, None),
            ("NVD-CVE-2026-0004", "NVD", "manual one", None, None, None, 0, "manual"),
        ]
        for tid, src, desc, cwe, aliases, kw, syn, wm in rows:
            self.conn.execute("INSERT INTO threats (threat_id, source, title, description, cwe_ids, cve_aliases, "
                              "detection_keywords, is_synthetic, weakness_method, item_type, ai_relevant) "
                              "VALUES (?,?,?,?,?,?,?,?,?, 'vulnerability', 1)",
                              (tid, src, desc, desc, cwe, aliases, kw, syn, wm))
        self.conn.commit()
        self.ids = [r[0] for r in rows]

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.tmp)

    def lookups(self, **kw):
        kw.setdefault("get", MagicMock(side_effect=fake_get))
        return Lookups(sleep=lambda s: None, pause=0, cache_path=os.path.join(self.tmp, "cache.json"), **kw)

    def row(self, tid):
        self.conn.row_factory = sqlite3.Row
        r = dict(self.conn.execute("SELECT * FROM threats WHERE threat_id = ?", (tid,)).fetchone())
        self.conn.row_factory = None
        return r

    def test_new_rows_get_cwe_product_and_classification(self):
        lk = self.lookups()
        rep = enrich_rows(self.conn, self.ids, lk, {"NVD-CVE-2026-0001": ["cpe:2.3:a:acme:chat:1.0:*:*:*:*:*:*:*"]})
        nvd = self.row("NVD-CVE-2026-0001")
        self.assertEqual((nvd["vendor"], nvd["product"], nvd["product_source"]), ("acme", "chat", "cpe"))
        self.assertEqual(nvd["weakness_class"], "injection_sql")
        euvd = self.row("EUVD-2026-1")
        self.assertEqual(json.loads(euvd["cwe_ids"]), ["CWE-918"])
        self.assertEqual((euvd["product"], euvd["product_source"]), ("fetcher", "cna"))
        self.assertEqual(euvd["weakness_class"], "ssrf")
        ghsa = self.row("GHSA-aaaa-bbbb-cccc")
        self.assertEqual((ghsa["product"], ghsa["product_source"]), ("PyPI/torchx", "package"))
        self.assertEqual((ghsa["weakness_class"], ghsa["ai_category"]), ("deserialization", "LLM03"))
        self.assertIsNone(self.row("CVE-2024-1001")["weakness_class"])        # synthetic: untouched
        self.assertIsNone(self.row("NVD-CVE-2026-0004")["weakness_class"])    # manual: untouched
        self.assertEqual(lk.calls, 3)   # NVD for the EUVD alias, CNA for it, NVD for the manual row's product
        self.assertTrue(all(e["from"] in ("live", "cache") for e in rep["lookups"]))
        self.assertEqual(rep["counts"]["pending"], 0)

    def test_new_rows_get_the_agent_category_too(self):
        from core.agent_rules import classify_asi
        self.conn.execute("INSERT INTO threats (threat_id, source, title, description, cwe_ids, item_type, "
                          "ai_relevant, asi_category, asi_method, asi_reason) VALUES "
                          "('NVD-CVE-2026-0005', 'NVD', 'kept', 'kept', '[\"CWE-79\"]', 'vulnerability', 1, "
                          "'ASI02', 'manual', 'maintainer')")
        rep = enrich_rows(self.conn, self.ids + ["NVD-CVE-2026-0005"], self.lookups())
        for tid in ("NVD-CVE-2026-0001", "EUVD-2026-1", "GHSA-aaaa-bbbb-cccc", "NVD-CVE-2026-0004"):
            r = self.row(tid)
            self.assertIsNotNone(r["asi_category"], tid)
            expected = classify_asi(r)       # same rule as scripts/maintenance/classify_asi_2026_12.py
            self.assertEqual({k: r[k] for k in expected}, expected, tid)
        self.assertIsNone(self.row("CVE-2024-1001")["asi_category"])          # synthetic: untouched
        kept = self.row("NVD-CVE-2026-0005")                                     # manual: untouched
        self.assertEqual((kept["asi_category"], kept["asi_method"]), ("ASI02", "manual"))
        self.assertEqual(rep["counts"]["asi"], 4)

    def test_pending_row_gets_no_agent_category(self):
        enrich_rows(self.conn, ["EUVD-2026-1"], self.lookups(max_calls=0))
        self.assertIsNone(self.row("EUVD-2026-1")["asi_category"])

    def test_budget_leaves_rows_pending_not_misclassified(self):
        lk = self.lookups(max_calls=0)
        rep = enrich_rows(self.conn, ["EUVD-2026-1"], lk)
        self.assertIsNone(self.row("EUVD-2026-1")["weakness_class"])
        self.assertEqual(rep["counts"]["pending"], 1)
        self.assertEqual(rep["lookups"][0]["from"], "budget")

    def test_offline_makes_no_call(self):
        lk = Lookups(sleep=lambda s: None, pause=0)     # no get given, ASIF_OFFLINE set by conftest
        self.assertTrue(lk.offline)
        rep = enrich_rows(self.conn, ["EUVD-2026-1"], lk)
        self.assertEqual(rep["lookups"][0]["from"], "offline")
        self.assertEqual(lk.calls, 0)

    def test_cache_is_reused_across_runs(self):
        first = self.lookups()
        enrich_rows(self.conn, ["EUVD-2026-1"], first)
        first.save()
        self.conn.execute("UPDATE threats SET cwe_ids = NULL, product = NULL, weakness_class = NULL, "
                          "ai_category = NULL WHERE threat_id = 'EUVD-2026-1'")
        second = self.lookups(get=MagicMock(side_effect=AssertionError("no live call expected")))
        enrich_rows(self.conn, ["EUVD-2026-1"], second)
        self.assertEqual(second.calls, 0)
        self.assertEqual(self.row("EUVD-2026-1")["weakness_class"], "ssrf")

    def test_pipeline_helper_writes_a_log(self):
        from pipeline.process import enrich_new_rows
        rep = enrich_new_rows(self.conn, ["GHSA-aaaa-bbbb-cccc"], {}, self.db, get=MagicMock(side_effect=fake_get))
        self.assertTrue(os.path.exists(rep["log"]))
        self.assertEqual(rep["counts"]["classified"], 1)

    def test_cve_of(self):
        self.assertEqual(cve_of({"threat_id": "NVD-CVE-2026-1"}), "CVE-2026-1")
        self.assertEqual(cve_of({"threat_id": "EUVD-1", "cve_aliases": '["CVE-1-1", "CVE-1-2"]'}), None)


if __name__ == "__main__":
    unittest.main()
