"""
Tests for scripts/maintenance/backfill_publication_dates_2026_12.py -
mocked EUVD / CIRCL answers, temporary database, no network.
"""

import importlib.util
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "backfill_pd", ROOT / "scripts" / "maintenance" / "backfill_publication_dates_2026_12.py")
backfill_pd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(backfill_pd)


def _resp(payload, status=200):
    r = MagicMock(status_code=status, headers={})
    r.json.return_value = payload
    r.raise_for_status = MagicMock(side_effect=None if status < 400 else RuntimeError(f"HTTP {status}"))
    return r


class TestBackfillPublicationDates(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT, source TEXT, "
                     "title TEXT, published_at TEXT, published_precision TEXT)")
        conn.executemany("INSERT INTO threats (threat_id, source, title) VALUES (?,?,?)", [
            ("CNVD-2026-1", "CNVD", "a"), ("CNVD-2026-2", "CNVD", "b"),
            ("BDU-2026-00001", "FSTEC", "c"), ("EUVD-2026-1", "EUVD", "d"),
        ])
        conn.commit()
        conn.close()
        self.logs = os.path.join(self.tmp, "logs")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _get(self, url, params=None, **kw):
        if "enisaid" in url:
            return _resp({"datePublished": "Apr 28, 2025, 3:58:54 PM", "dateUpdated": "May 1, 2025, 1:00:00 PM"})
        if "BDU:2026-00001" in url:
            return _resp([{"vul_data": {"Дата публикации": "16.02.2026", "Дата выявления": "10.02.2026"}}])
        return _resp({"openTime": "2026-08-12", "submitTime": "2026-07-15"})

    def test_publication_field_not_other_dates(self):
        rep = backfill_pd.backfill(self.db, apply=True, get=self._get, pause=0, log_dir=self.logs, trial=1)
        conn = sqlite3.connect(self.db)
        rows = dict(conn.execute("SELECT threat_id, published_at FROM threats").fetchall())
        conn.close()
        self.assertEqual(rows, {"CNVD-2026-1": "2026-08-12", "CNVD-2026-2": "2026-08-12",
                                "BDU-2026-00001": "2026-02-16", "EUVD-2026-1": "2025-04-28"})
        with open(rep["log"], encoding="utf-8") as f:
            log = json.load(f)
        # one trial row per source, recorded before the full pass
        self.assertEqual(sorted(r["source"] for r in log["trial"]), ["CNVD", "EUVD", "FSTEC"])

    def test_trial_failure_aborts_without_writing(self):
        calls = []

        def failing(url, **kw):
            calls.append(url)
            return _resp({}, status=500)

        rep = backfill_pd.backfill(self.db, apply=True, get=failing, pause=0, log_dir=self.logs, trial=1)
        self.assertEqual(rep["status"], "aborted_after_trial")
        conn = sqlite3.connect(self.db)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM threats WHERE published_at IS NOT NULL").fetchone()[0], 0)
        conn.close()
        self.assertFalse([f for f in os.listdir(self.tmp) if f.endswith(".bak")])
        self.assertTrue(os.path.exists(rep["log"]))


if __name__ == "__main__":
    unittest.main()
