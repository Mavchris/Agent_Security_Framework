"""scripts/maintenance/backfill_ranges_2026_12.py: the rows created after the
December load get their ranges; recorded answers, temporary database, no network."""

import importlib.util
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core import range_sources as RS
from pipeline.process import create_database
from tests.test_range_sources import Net

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("backfill", ROOT / "scripts" / "maintenance" / "backfill_ranges_2026_12.py")
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)


class TestBackfill(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        create_database(self.db)
        c = sqlite3.connect(self.db)
        rows = [  # threat_id, source, canonical_id, duplicate_of, created_at, ai_relevant, aliases
            ("EUVD-2026-99993", "EUVD", "CVE-2026-99993", None, "2026-12-25 08:00:00", 1, '["CVE-2026-99993"]'),
            ("EUVD-2026-99995", "EUVD", "CVE-2026-99995", None, "2026-12-26 08:00:00", 0, '["CVE-2026-99995"]'),
            ("EUVD-2026-00001", "EUVD", "CVE-2026-00001", None, "2026-12-20 08:00:00", 1, '["CVE-2026-00001"]'),
            # an NVD row of the load, with its range, and an EUVD duplicate collected after it
            ("NVD-CVE-2026-99991", "NVD", "CVE-2026-99991", None, "2026-12-20 08:00:00", 1, '["CVE-2026-99991"]'),
            ("EUVD-2026-99991", "EUVD", "CVE-2026-99991", "NVD-CVE-2026-99991", "2026-12-25 09:00:00", 1,
             '["CVE-2026-99991"]'),
        ]
        for tid, src, cid, dup, created, ai, aliases in rows:
            c.execute("INSERT INTO threats (threat_id, title, source, canonical_id, duplicate_of, created_at, "
                      "ai_relevant, cve_aliases, item_type, is_synthetic) VALUES (?, 't', ?, ?, ?, ?, ?, ?, "
                      "'vulnerability', 0)", (tid, src, cid, dup, created, ai, aliases))
        src = RS.RangeSources(os.path.join(self.tmp, "range_cache"), nvd_fetch=Net().nvd_fetch, get=Net().get,
                              sleep=lambda s: None)
        try:   # the December load gave the NVD row its range; its record is in the cache
            found, _, _ = src.ranges_for({"threat_id": "NVD-CVE-2026-99991", "source": "NVD",
                                          "cve_aliases": '["CVE-2026-99991"]'})
        finally:
            src.close()
        RS.insert_ranges(c, found, "2026-12-24T13:02:00+00:00")
        c.commit()
        c.close()
        self.cache = os.path.join(self.tmp, "range_cache")
        self.logs = os.path.join(self.tmp, "logs")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_it(self, apply, net):
        src = RS.RangeSources(self.cache, nvd_fetch=net.nvd_fetch, get=net.get, sleep=lambda s: None)
        try:
            return B.run(self.db, apply=apply, cache_dir=self.cache, log_dir=self.logs, sources=src, trial=1,
                         out=lambda *a: None)
        finally:
            src.close()

    def count(self, sql):
        c = sqlite3.connect(self.db)
        try:
            return c.execute(sql).fetchone()[0]
        finally:
            c.close()

    def test_dry_run_writes_nothing_then_apply_then_zero(self):
        dry = self.run_it(False, Net())
        self.assertEqual(dry["targets"], 3)                      # the rows before the load are left alone
        self.assertEqual(dry["before"]["created_after_load"],
                         {"reference_rows": 2, "without_range": 2, "without_range_ai_relevant": 1})
        # CVE-2026-99993 has ranges at NVD and the CNA, CVE-2026-99995 none
        self.assertEqual(dry["after_expected"]["created_after_load"]["without_range"], 1)
        self.assertEqual(self.count("SELECT COUNT(*) FROM affected_ranges"), 1)   # the one of the load
        self.assertEqual(self.count("SELECT COUNT(*) FROM range_checks"), 0)
        self.assertTrue(os.path.isfile(dry["log"]))

        app = self.run_it(True, Net())
        self.assertTrue(os.path.isfile(app["backup"]))
        self.assertEqual(app["trial"]["read_back"], 1)
        self.assertEqual(app["after"]["created_after_load"],
                         {"reference_rows": 2, "without_range": 1, "without_range_ai_relevant": 0})
        self.assertEqual(app["second_pass_added"], 0)
        self.assertEqual(app["integrity_check"], "ok")
        self.assertEqual(self.count("SELECT status FROM range_checks WHERE threat_id = 'EUVD-2026-99995'"),
                         "pending")
        self.assertEqual(self.count("SELECT status FROM range_checks WHERE threat_id = 'EUVD-2026-99993'"),
                         "loaded")

        # the duplicate is left to its group: no range of its own, before or after the second pass
        self.assertEqual(self.count("SELECT COUNT(*) FROM affected_ranges WHERE threat_id = 'EUVD-2026-99991'"), 0)
        self.assertEqual(self.count("SELECT reason FROM range_checks WHERE threat_id = 'EUVD-2026-99991'"),
                         RS.GROUP_REASON)

        again = self.run_it(True, Net())                         # every target checked: nothing to do
        self.assertEqual((again["targets"], again["second_pass_added"]), (0, 0))

    def test_a_failing_network_leaves_rows_pending(self):
        app = self.run_it(True, Net(fail=True))
        self.assertEqual(app["result"]["pending"], 2)
        self.assertEqual(self.count("SELECT COUNT(*) FROM affected_ranges"), 1)   # the one of the load


if __name__ == "__main__":
    unittest.main()
