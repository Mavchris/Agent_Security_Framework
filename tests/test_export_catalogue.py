"""CSV export of a catalogue selection: the script (scripts/export_catalogue.py)
and the browser download (GET /v1/threats/export.csv). Same rows as the list,
every page, read only, formulas neutralised; the download has a row limit."""

import csv
import hashlib
import io
import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from core import catalogue_export, paths, stats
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


class DownloadTest(unittest.TestCase):
    """GET /v1/threats/export.csv: the list's query, as a file."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        build_db(self.db)
        from api.app import app
        self.patch = patch.object(paths, "THREATS_DB", self.db)
        self.patch.start()
        self.client = TestClient(app)

    def tearDown(self):
        self.patch.stop()
        shutil.rmtree(self.tmp)

    def rows(self, r):
        return list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"), newline=""), delimiter=";"))

    def test_same_rows_as_the_list_and_as_the_script(self):
        query = "ai_category=LLM01&ai_category=LLM06&item_type=vulnerability"
        r = self.client.get(f"/v1/threats/export.csv?{query}")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.headers["content-type"].startswith("text/csv"))
        self.assertRegex(r.headers["content-disposition"], r'^attachment; filename="catalogue_\d{8}_\d{6}\.csv"$')
        self.assertEqual(r.headers["cache-control"], "no-store")
        self.assertTrue(r.content.startswith(b"\xef\xbb\xbf"))                  # BOM, for spreadsheets
        rows = self.rows(r)
        self.assertEqual(rows[0], list(stats.LIST_COLUMNS))
        listed = self.client.get(f"/v1/threats?{query}").json()
        self.assertEqual([x[0] for x in rows[1:]], [i["threat_id"] for i in listed["items"]])
        script = _read(ex.export(self.db, query, os.path.join(self.tmp, "out"))["path"])
        self.assertEqual(rows, script)
        # view parameters and kev, as in the list
        self.assertEqual(len(self.rows(self.client.get("/v1/threats/export.csv?include_duplicates=true"))) - 1, 5)
        self.assertEqual(len(self.rows(self.client.get("/v1/threats/export.csv?kev=true"))) - 1, 1)

    def test_formulas_are_neutralised(self):
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE threats SET title = '@SUM(1+1)*cmd|' WHERE threat_id = 'GHSA-aaaa-bbbb-cccc'")
        conn.commit()
        conn.close()
        rows = self.rows(self.client.get("/v1/threats/export.csv?q=vllm"))
        self.assertEqual(rows[1][list(stats.LIST_COLUMNS).index("title")], "'@SUM(1+1)*cmd|")

    def test_row_limit(self):
        with patch.object(catalogue_export, "EXPORT_MAX_ROWS", 3):
            r = self.client.get("/v1/threats/export.csv")                    # 4 rows in the default view
            self.assertEqual(r.status_code, 413)
            self.assertIn("scripts/export_catalogue.py", r.json()["detail"])
            ok = self.client.get("/v1/threats/export.csv?kev=true")
            self.assertEqual(ok.status_code, 200)
        with patch.object(stats, "PAGE_SIZE_MAX", 1):                       # every page, not only the first
            self.assertEqual(len(self.rows(self.client.get("/v1/threats/export.csv"))) - 1, 4)

    def test_read_only_and_same_validation_as_the_list(self):
        before = _digest(self.db)
        self.client.get("/v1/threats/export.csv")
        self.assertEqual(_digest(self.db), before)
        self.assertFalse(os.path.exists(self.db + "-wal"))
        self.assertEqual(self.client.get("/v1/threats/export.csv?flag=nope").status_code, 422)
        self.assertEqual(self.client.post("/v1/threats/export.csv").status_code, 405)
        # not read as a record id (the route is declared before /threats/{threat_id})
        self.assertEqual(self.client.get("/v1/threats/export.csv").status_code, 200)


if __name__ == "__main__":
    unittest.main()
