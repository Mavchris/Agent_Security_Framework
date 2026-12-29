"""Censys, OpenCTI and MISP modules removed in v2 (placeholder generators,
never a real collection). Their rows stay in the database, marked synthetic,
out of the default view, and the include_synthetic switch still shows them.
Temporary database, no network."""

import importlib.util
import inspect
import os
import shutil
import sqlite3
import tempfile
import unittest

from core import stats
from core.data_quality import SYNTHETIC_SOURCES
from core.method import SOURCES
from core.views import default_view
from tests.test_views_stats import build_db

REMOVED = {"censys": "Censys", "opencti": "OpenCTI", "misp": "MISP"}


class TestModulesRemoved(unittest.TestCase):
    def test_scraper_modules_are_gone(self):
        for name in REMOVED:
            self.assertIsNone(importlib.util.find_spec(f"scrapers.{name}_scraper"), name)

    def test_pipeline_no_longer_runs_them(self):
        from pipeline import process
        for source in REMOVED.values():
            self.assertNotIn(source, process.PIPELINE_SOURCES)
        self.assertNotIn("include_synthetic", inspect.signature(process.run_pipeline).parameters)
        self.assertNotIn("--include-synthetic", inspect.getsource(process))

    def test_rows_still_recognised_as_synthetic(self):
        self.assertEqual(set(SYNTHETIC_SOURCES), set(REMOVED.values()))

    def test_method_page_says_removed(self):
        by = {s["id"]: s for s in SOURCES}
        for sid, source in REMOVED.items():
            self.assertEqual(by[sid]["db_sources"], [source])
            self.assertEqual(by[sid]["status"], "disabled")
            self.assertTrue(by[sid]["content"].startswith("Module retiré en v2"), sid)


class TestRowsKeptOutOfView(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        build_db(self.db)                     # includes CENSYS-1, synthetic
        conn = sqlite3.connect(self.db)
        conn.execute("INSERT INTO threats (threat_id, source, item_type, ai_relevant, is_synthetic, title) "
                     "VALUES ('CTI-CTI-001', 'OpenCTI', 'placeholder', 1, 1, 'APT')")
        conn.commit()
        conn.close()
        self.conn = stats.connect_ro(self.db)

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.tmp)

    def _ids(self, view):
        return {r[0] for r in self.conn.execute(f"SELECT threat_id FROM threats WHERE {view.where}")}

    def test_kept_hidden_by_default_and_shown_by_the_switch(self):
        rows = {r[0] for r in self.conn.execute(
            "SELECT threat_id FROM threats WHERE source IN ('Censys', 'OpenCTI') AND is_synthetic = 1")}
        self.assertEqual(rows, {"CENSYS-1", "CTI-CTI-001"})
        self.assertFalse(rows & self._ids(default_view()))
        self.assertEqual(rows & self._ids(default_view(include_synthetic=True, include_disabled_sources=True)),
                         rows)

    def test_method_counts_them_as_synthetic_none_in_view(self):
        m = stats.method(self.conn, self.db)
        by = {s["id"]: s for s in m["sources"]}
        self.assertEqual(m["unlisted_sources"], [])
        self.assertEqual((by["censys"]["rows"], by["censys"]["synthetic"], by["censys"]["in_view"]), (1, 1, 0))
        self.assertEqual((by["opencti"]["rows"], by["opencti"]["synthetic"], by["opencti"]["in_view"]), (1, 1, 0))
        self.assertEqual(by["misp"]["rows"], 0)


if __name__ == "__main__":
    unittest.main()
