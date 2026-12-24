"""Step 8 of Vague D1 part 5: the old routes (/threats, /threats/{id},
/stats, /sources, /threat-types) read the default view like /v1, expose the
new fields and document threat_type as a legacy field. No network."""

import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import api.app as A  # noqa: E402
from core import stats  # noqa: E402
from core.views import default_view  # noqa: E402
from tests.test_views_stats import build_db  # noqa: E402

NEW_FIELDS = ("weakness_class", "weakness_confidence", "ai_category", "ai_confidence", "asi_category",
              "asi_confidence", "product", "vendor", "kev_date_added", "item_type")


class TestLegacyRoutes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        build_db(self.db)
        self.patch = patch.object(A, "DB_PATH", self.db)
        self.patch.start()
        self.client = TestClient(A.app)
        self.conn = stats.connect_ro(self.db)

    def tearDown(self):
        self.conn.close()
        self.patch.stop()
        shutil.rmtree(self.tmp)

    def get(self, url):
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def all_rows(self):
        c = sqlite3.connect(self.db)
        try:
            return c.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
        finally:
            c.close()

    def test_threats_reads_the_default_view(self):
        body = self.get("/threats?limit=1000")
        view_total = stats.total(self.conn, default_view())
        self.assertEqual(body["total"], view_total)
        self.assertLess(view_total, self.all_rows())  # the fixture has excluded rows
        self.assertTrue(body["view"]["default"])
        wide = self.get("/threats?limit=1000&include_synthetic=true&include_duplicates=true"
                        "&include_non_relevant=true&include_disabled_sources=true&include_withdrawn=true")
        self.assertEqual(wide["total"], self.all_rows())

    def test_threats_expose_the_new_fields_and_flag_threat_type_as_legacy(self):
        body = self.get("/threats?limit=5")
        for field in NEW_FIELDS:
            self.assertIn(field, body["threats"][0])
        self.assertIn("threat_type", body["legacy_fields"])

    def test_item_type_filter(self):
        body = self.get("/threats?item_type=vulnerability&limit=1000")
        self.assertTrue(body["threats"])
        self.assertEqual({t["item_type"] for t in body["threats"]}, {"vulnerability"})

    def test_one_threat_says_whether_it_is_in_the_view(self):
        c = sqlite3.connect(self.db)
        shown = c.execute(f"SELECT threat_id FROM threats WHERE {default_view().where} LIMIT 1").fetchone()[0]
        hidden = c.execute(f"SELECT threat_id FROM threats WHERE NOT ({default_view().where}) LIMIT 1").fetchone()[0]
        c.close()
        a = self.get(f"/threats/{shown}")
        self.assertTrue(a["in_default_view"])
        self.assertEqual(a["excluded_because"], [])
        b = self.get(f"/threats/{hidden}")
        self.assertFalse(b["in_default_view"])
        self.assertTrue(b["excluded_because"])

    def test_stats_on_the_view_by_item_type(self):
        body = self.get("/stats")
        view = default_view()
        self.assertEqual(body["total_threats"], stats.total(self.conn, view))
        self.assertEqual(sum(body["by_item_type"].values()), body["total_threats"])
        self.assertEqual(body["by_item_type"],
                         {r["value"]: r["count"] for r in stats.breakdown(self.conn, "item_type", view)})
        self.assertIn("threat_type", body["legacy_fields"])
        self.assertIn("by_threat_type", body)  # kept for compatibility

    def test_sources_and_threat_types(self):
        body = self.get("/sources")
        self.assertEqual(body["sources"], sorted(r["value"] for r in stats.breakdown(self.conn, "source", default_view())))
        self.assertTrue(self.get("/threat-types")["legacy"])


if __name__ == "__main__":
    unittest.main()
