"""A collection never leaves new rows unenriched (pipeline.process, step 3).

- New rows are enriched before duplicates are linked, in the same
  transaction, committed once at the end.
- A new row whose enrichment could not be done (CWE lookup impossible:
  offline, call budget spent, network error; or an error in the
  enrichment) is not stored; its pipeline source is reported failed, the run
  is 'partial', and the source stays due for the next run.
- An error after the inserts (here in link_duplicates) leaves the database
  as it was: nothing of the run is committed.
Temporary database, no network."""

import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from core import collection_log
from core.collection_schedule import last_collected
from tests.test_enrichment import NVD, fake_get
from tests.test_pipeline import _make_threat, _mocked_scrapers

THREATS = {
    # needs an NVD lookup for its CWE (EUVD gives none)
    "EUVDScraper": [_make_threat("EUVD", 1, threat_id="EUVD-2026-1", severity="high", severity_source="cvss",
                                 cvss_score=8.1, published="2026-11-02", cve_aliases=["CVE-2026-9999"])],
    # CWE given by the scraper: no lookup needed
    "NVDScraper": [_make_threat("NVD", 1, threat_id="NVD-CVE-2026-9999", severity="critical",
                                severity_source="cvss", published="2026-11-03", cwe_ids=["CWE-79"])],
    "ArxivScraper": [_make_threat("ArXiv", 1, threat_id="ARX-2501.00001v1", severity="medium",
                                  severity_source="default")],
}


class _Run(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_pipeline(self, **kw):
        from pipeline.process import run_pipeline
        with _mocked_scrapers(THREATS), \
                patch.dict(NVD, {"CVE-2026-9999": {"cwes": ["CWE-79"], "cpes": []}}), \
                patch("core.enrichment.time.sleep"):
            return run_pipeline(db_path=self.db, **kw)

    def rows(self):
        c = sqlite3.connect(self.db)
        try:
            return {r[0]: r[1:] for r in c.execute(
                "SELECT threat_id, weakness_class, ai_category, asi_category, duplicate_of FROM threats")}
        finally:
            c.close()

    def last_run(self):
        c = sqlite3.connect(self.db)
        try:
            return c.execute("SELECT status, failed_sources, inserted FROM collection_runs "
                             "ORDER BY id DESC LIMIT 1").fetchone()
        finally:
            c.close()


class TestWithheldRows(_Run):
    def test_every_stored_row_is_enriched(self):
        r = self.run_pipeline(enrich_get=fake_get)
        rows = self.rows()
        self.assertEqual(set(rows), {"EUVD-2026-1", "NVD-CVE-2026-9999", "ARX-2501.00001v1"})
        for tid, (weakness, ai, asi, _) in rows.items():
            self.assertTrue(weakness and ai and asi, tid)
        self.assertEqual(r["withheld"], 0)
        self.assertEqual(self.last_run()[0], "success")

    def test_row_whose_lookup_is_impossible_is_not_stored(self):
        with patch.dict(os.environ, {"ASIF_OFFLINE": "1"}):
            r = self.run_pipeline()  # offline, no fake: the EUVD CWE lookup cannot be done
        rows = self.rows()
        self.assertNotIn("EUVD-2026-1", rows)
        self.assertEqual(set(rows), {"NVD-CVE-2026-9999", "ARX-2501.00001v1"})
        for tid, (weakness, ai, asi, _) in rows.items():
            self.assertTrue(weakness and ai and asi, tid)
        self.assertEqual(r["withheld"], 1)
        self.assertIn("EUVD", r["failed_sources"])
        status, failed, inserted = self.last_run()
        self.assertEqual(status, "partial")
        self.assertIn("EUVD", failed)
        self.assertEqual(inserted, 2)
        c = sqlite3.connect(self.db)
        try:
            collected = last_collected(c)
        finally:
            c.close()
        self.assertNotIn("EUVD", collected)  # stays due for the next run
        self.assertIn("NVD", collected)

    def test_withheld_row_is_stored_by_the_next_run(self):
        """Never lost: the EUVD scraper is not windowed by date (it queries text and
        pages), so the next run gets the row again; its source stayed due."""
        with patch.dict(os.environ, {"ASIF_OFFLINE": "1"}):
            first = self.run_pipeline()
        self.assertEqual(first["withheld"], 1)
        self.assertNotIn("EUVD-2026-1", self.rows())
        second = self.run_pipeline(enrich_get=fake_get)
        self.assertEqual(second["withheld"], 0)
        self.assertNotIn("EUVD", second["failed_sources"])
        weakness, ai, asi, _ = self.rows()["EUVD-2026-1"]
        self.assertTrue(weakness and ai and asi)
        self.assertEqual(self.last_run()[0], "success")
        c = sqlite3.connect(self.db)
        try:
            self.assertIn("EUVD", last_collected(c))
        finally:
            c.close()

    def test_error_in_the_enrichment_of_one_row(self):
        from core import enrichment
        real = enrichment.enrich_rows

        def flaky(conn, ids, lookups, cpes=None):
            if list(ids) == ["ARX-2501.00001v1"]:
                raise RuntimeError("boom")
            return real(conn, ids, lookups, cpes)

        with patch("core.enrichment.enrich_rows", side_effect=flaky):
            r = self.run_pipeline(enrich_get=fake_get)
        self.assertNotIn("ARX-2501.00001v1", self.rows())
        self.assertEqual(r["withheld"], 1)
        self.assertIn("ArXiv", r["failed_sources"])


class TestIdentifierOnlyMarkerAtCollection(_Run):
    def test_new_row_relevant_only_through_a_file_name_is_marked(self):
        from pipeline.process import run_pipeline
        threats = {"NVDScraper": [_make_threat("NVD", 1, threat_id="NVD-CVE-2026-8888", severity="high",
                                               severity_source="cvss", published="2026-11-03", cwe_ids=["CWE-89"],
                                               description="SQL injection in the file ~/llm.php of a plugin.")]}
        with _mocked_scrapers(threats), patch("core.enrichment.time.sleep"):
            run_pipeline(db_path=self.db, enrich_get=fake_get)
        c = sqlite3.connect(self.db)
        try:
            relevant, flags = c.execute("SELECT ai_relevant, record_flags FROM threats "
                                        "WHERE threat_id = 'NVD-CVE-2026-8888'").fetchone()
        finally:
            c.close()
        self.assertEqual((relevant, flags), (1, '["relevance_review"]'))


class TestOneTransaction(_Run):
    def test_enriched_before_duplicates_are_linked(self):
        from core import data_quality
        seen = {}

        def spy(conn):
            seen.update({r[0]: r[1] for r in conn.execute("SELECT threat_id, weakness_class FROM threats")})
            return data_quality.link_duplicates(conn)

        with patch("pipeline.process.link_duplicates", side_effect=spy):
            self.run_pipeline(enrich_get=fake_get)
        self.assertEqual(set(seen), {"EUVD-2026-1", "NVD-CVE-2026-9999", "ARX-2501.00001v1"})
        self.assertTrue(all(seen.values()), seen)
        rows = self.rows()
        self.assertIsNotNone(rows["NVD-CVE-2026-9999"][3] or rows["EUVD-2026-1"][3])  # linked

    def test_failure_after_the_inserts_commits_nothing(self):
        with patch("pipeline.process.link_duplicates", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                self.run_pipeline(enrich_get=fake_get)
        self.assertEqual(self.rows(), {})
        self.assertEqual(self.last_run()[0], "failed")
        self.assertEqual(collection_log.STATUSES[-1], "failed")


if __name__ == "__main__":
    unittest.main()
