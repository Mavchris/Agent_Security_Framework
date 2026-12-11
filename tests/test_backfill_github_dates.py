"""
Tests for scripts/maintenance/backfill_github_dates_2026_12.py on a
temporary database with mocked GitHub answers - no network, never
data/threats.db.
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
    "backfill_gh", ROOT / "scripts" / "maintenance" / "backfill_github_dates_2026_12.py")
backfill_gh = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(backfill_gh)

TOKEN = "github_pat_TEST_SECRET_VALUE"


def _resp(status, payload=None):
    r = MagicMock(status_code=status)
    r.json.return_value = payload or {}
    r.raise_for_status = MagicMock(side_effect=None if status < 400 else RuntimeError(f"HTTP {status}"))
    return r


class TestBackfillGithubDates(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT, source TEXT, "
                     "title TEXT, published_at TEXT, published_precision TEXT)")
        conn.executemany("INSERT INTO threats (threat_id, source, title, published_at) VALUES (?,?,?,?)", [
            ("GH-1", "GitHub", "repo one", None),
            ("GH-2", "GitHub", "deleted repo", None),
            ("GH-3", "GitHub", "already dated", "2020-05-05"),
            ("CVE-2024-1", "CVE", "not github", None),
        ])
        conn.commit()
        conn.close()
        answers = {"/1": _resp(200, {"created_at": "2024-07-23T10:00:00Z"}), "/2": _resp(404)}
        self.get = MagicMock(side_effect=lambda url, **kw: answers[url[url.rfind("/"):]])

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _rows(self):
        conn = sqlite3.connect(self.db)
        rows = conn.execute("SELECT threat_id, title, published_at, published_precision "
                            "FROM threats ORDER BY id").fetchall()
        conn.close()
        return rows

    def test_dry_run_changes_nothing(self):
        before = self._rows()
        rep = backfill_gh.backfill(self.db, TOKEN, get=self.get, pause=0, log_dir=os.path.join(self.tmp, "logs"))
        self.assertEqual(rep["counts"], {"filled": 1, "http_404": 1})
        self.assertEqual(self._rows(), before)
        self.assertFalse([f for f in os.listdir(self.tmp) if f.endswith(".bak")])

    def test_apply_fills_only_the_date_with_backup_and_log(self):
        logs = os.path.join(self.tmp, "logs")
        rep = backfill_gh.backfill(self.db, TOKEN, apply=True, get=self.get, pause=0, log_dir=logs)
        self.assertEqual(self._rows(), [
            ("GH-1", "repo one", "2024-07-23", "day"),
            ("GH-2", "deleted repo", None, None),
            ("GH-3", "already dated", "2020-05-05", None),
            ("CVE-2024-1", "not github", None, None),
        ])
        self.assertTrue(os.path.exists(rep["backup"]))
        with open(rep["log"], encoding="utf-8") as f:
            log_text = f.read()
        self.assertNotIn(TOKEN, log_text)
        self.assertEqual(json.loads(log_text)["counts"]["filled"], 1)

    def test_token_sent_as_header_only(self):
        backfill_gh.backfill(self.db, TOKEN, get=self.get, pause=0, log_dir=os.path.join(self.tmp, "logs"))
        url, kwargs = self.get.call_args.args[0], self.get.call_args.kwargs
        self.assertNotIn(TOKEN, url)
        self.assertEqual(kwargs["headers"]["Authorization"], f"Bearer {TOKEN}")

    def test_errors_never_carry_the_token(self):
        self.get.side_effect = RuntimeError(f"boom {TOKEN}")
        rep = backfill_gh.backfill(self.db, TOKEN, get=self.get, pause=0, log_dir=os.path.join(self.tmp, "logs"))
        self.assertNotIn(TOKEN, json.dumps(rep))

    def test_trial_error_aborts_before_full_pass_and_writes_nothing(self):
        logs = os.path.join(self.tmp, "logs")
        self.get.side_effect = RuntimeError("API down")
        before = self._rows()
        rep = backfill_gh.backfill(self.db, TOKEN, apply=True, get=self.get, pause=0, log_dir=logs, trial=1)
        self.assertEqual(rep["status"], "aborted_after_trial")
        self.assertEqual(self.get.call_count, 1)          # only the trial row was requested
        self.assertEqual(self._rows(), before)
        self.assertTrue(os.path.exists(rep["log"]))       # the trial is visible in the log

    def test_trial_is_recorded_in_the_log(self):
        logs = os.path.join(self.tmp, "logs")
        rep = backfill_gh.backfill(self.db, TOKEN, apply=True, get=self.get, pause=0, log_dir=logs, trial=1)
        with open(rep["log"], encoding="utf-8") as f:
            log = json.load(f)
        self.assertEqual([r["threat_id"] for r in log["trial"]], ["GH-1"])
        self.assertEqual(log["status"], "complete")


if __name__ == "__main__":
    unittest.main()
