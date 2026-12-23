"""CSV export of a catalogue selection (scripts/export_catalogue.py): same rows as
the API, every page, read only, into the given folder, formulas neutralised."""

import csv
import hashlib
import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from core import stats
from scripts import export_catalogue as ex
from tests.test_views_stats import build_db


def _read(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.reader(f, delimiter=";"))


def _digest(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class ExportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        build_db(self.db)
        self.out = os.path.join(self.tmp, "local_exports")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_same_rows_as_the_api_for_the_same_query(self):
        query = "ai_category=LLM01&ai_category=LLM06&item_type=vulnerability"
        rep = ex.export(self.db, query, self.out)
        rows = _read(rep["path"])
        self.assertEqual(rows[0], list(stats.LIST_COLUMNS))
        conn = stats.connect_ro(self.db)
        api = stats.list_threats(conn, None, {"ai_category": ["LLM01", "LLM06"], "item_type": ["vulnerability"]})
        conn.close()
        self.assertEqual([r[0] for r in rows[1:]], [i["threat_id"] for i in api["items"]])
        self.assertEqual(rep["rows"], api["total"])
        self.assertTrue(rep["path"].startswith(self.out))

    def test_every_page_is_exported(self):
        with patch.object(stats, "PAGE_SIZE_MAX", 1):
            rep = ex.export(self.db, "", self.out)
        self.assertEqual(rep["rows"], 4)                  # the default view of the fixture, one page at a time
        self.assertEqual(len(_read(rep["path"])) - 1, 4)

    def test_view_parameters_and_kev(self):
        self.assertEqual(ex.export(self.db, "include_duplicates=true", self.out)["rows"], 5)
        self.assertEqual(ex.export(self.db, "kev=true", self.out)["rows"], 1)

    def test_formulas_are_neutralised(self):
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE threats SET title = '=HYPERLINK(\"http://x\")' WHERE threat_id = 'GHSA-aaaa-bbbb-cccc'")
        conn.commit()
        conn.close()
        rows = _read(ex.export(self.db, "q=vllm", self.out)["path"])
        title = rows[1][list(stats.LIST_COLUMNS).index("title")]
        self.assertEqual(title, "'=HYPERLINK(\"http://x\")")
        for v in ("+1", "-1", "@SUM(A1)", "\tx"):
            self.assertTrue(ex.safe_cell(v).startswith("'"))
        self.assertEqual(ex.safe_cell("CVE-2026-1"), "CVE-2026-1")

    def test_read_only_and_never_overwrites(self):
        before = _digest(self.db)
        first = ex.export(self.db, "", self.out)["path"]
        with patch.object(ex, "datetime") as dt:
            dt.now.return_value.strftime.return_value = os.path.basename(first)[len("catalogue_"):-len(".csv")]
            second = ex.export(self.db, "", self.out)["path"]
        self.assertNotEqual(first, second)
        self.assertTrue(second.endswith("_2.csv"))
        self.assertEqual(_digest(self.db), before)
        self.assertFalse(os.path.exists(self.db + "-wal"))

    def test_unknown_parameters_are_refused(self):
        with self.assertRaises(ValueError):
            ex.parse_query("ai_category=LLM01&order=title;DROP TABLE threats")
        self.assertEqual(ex.main(["--db", self.db, "--out-dir", self.out, "--query", "nope=1"]), 2)
        self.assertFalse(os.path.exists(self.out))


if __name__ == "__main__":
    unittest.main()
