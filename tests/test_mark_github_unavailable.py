"""Tests for scripts/maintenance/mark_github_unavailable_2026_12.py - temp DB, mocked GitHub."""

import importlib.util
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "mark_gh", ROOT / "scripts" / "maintenance" / "mark_github_unavailable_2026_12.py")
mark_gh = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mark_gh)


class TestMarkGithubUnavailable(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT, source TEXT, "
                     "title TEXT, published_at TEXT)")
        conn.executemany("INSERT INTO threats (threat_id, source, title, published_at) VALUES (?,?,?,?)", [
            ("GH-1", "GitHub", "gone", None), ("GH-2", "GitHub", "still there", None),
            ("GH-3", "GitHub", "dated", "2024-01-01")])
        conn.commit()
        conn.close()
        self.get = MagicMock(side_effect=lambda url, **kw: MagicMock(
            status_code=404 if url.endswith("/1") else 200, raise_for_status=MagicMock()))

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _cols(self):
        conn = sqlite3.connect(self.db)
        cols = [r[1] for r in conn.execute("PRAGMA table_info(threats)")]
        conn.close()
        return cols

    def test_dry_run_does_not_even_alter_the_schema(self):
        rep = mark_gh.mark(self.db, "tok", get=self.get, pause=0)
        self.assertEqual(rep["to_mark"], 1)
        self.assertNotIn("record_flags", self._cols())

    def test_apply_flags_only_and_is_idempotent(self):
        logs = os.path.join(self.tmp, "logs")
        mark_gh.mark(self.db, "tok", apply=True, get=self.get, pause=0, log_dir=logs)
        conn = sqlite3.connect(self.db)
        rows = conn.execute("SELECT threat_id, title, record_flags FROM threats ORDER BY id").fetchall()
        conn.close()
        self.assertEqual(rows, [("GH-1", "gone", '["source_unavailable"]'),
                                ("GH-2", "still there", None), ("GH-3", "dated", None)])
        again = mark_gh.mark(self.db, "tok", apply=True, get=self.get, pause=0, log_dir=logs)
        self.assertEqual(again["to_mark"], 0)


if __name__ == "__main__":
    unittest.main()
