"""Planned collection (core.collection_schedule, scripts/run_collection.py,
its .ps1/.sh wrappers) and the freshness alert of the overview
(core.collection_log.freshness). No network: the pipeline is replaced by a
stub."""

import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from core import collection_log as L  # noqa: E402
from core.collection_schedule import FREQUENCIES, NOT_PLANNED, PLANNED, due_sources, last_collected  # noqa: E402
from core.write_lock import lock_path  # noqa: E402
import run_collection as R  # noqa: E402

NOW = datetime(2026, 12, 23, 2, 30, tzinfo=timezone.utc)


def add_run(conn, finished, status="success", counts=None, failed=None):
    L.ensure_table(conn)
    conn.execute("INSERT INTO collection_runs (started_at, finished_at, status, trigger, source_counts, "
                 "failed_sources) VALUES (?, ?, ?, 'scheduled', ?, ?)",
                 (finished.isoformat(), finished.isoformat(), status, json.dumps(counts or {}),
                  json.dumps(failed or [])))
    conn.commit()


class TestDueSources(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")

    def test_frequencies_asked(self):
        self.assertEqual(PLANNED, {"NVD": "daily", "OSV": "daily", "EUVD": "daily", "KEV": "daily",
                                   "CIRCL": "daily", "GitHub": "weekly", "ArXiv": "weekly", "CVE": "weekly",
                                   "ATLAS": "monthly"})
        from core.data_quality import DISABLED_SOURCES, SYNTHETIC_SOURCES
        from pipeline.process import PIPELINE_SOURCES
        real = [s for s in PIPELINE_SOURCES if s not in DISABLED_SOURCES and s not in SYNTHETIC_SOURCES]
        self.assertEqual(sorted(real), sorted(PLANNED))  # every real, enabled source is planned
        for s in list(PLANNED) + list(NOT_PLANNED):
            self.assertIn(s, PIPELINE_SOURCES)
        self.assertFalse(set(PLANNED) & set(NOT_PLANNED))

    def test_never_collected_is_due(self):
        self.assertEqual(due_sources(self.conn, NOW)["due"], list(PLANNED))

    def test_not_fetched_again_before_its_interval(self):
        counts = {s: 1 for s in PLANNED}
        add_run(self.conn, NOW - timedelta(hours=10), counts=counts)
        self.assertEqual(due_sources(self.conn, NOW)["due"], [])
        # the previous night, a little later than tonight's start: daily sources due, ATLAS not
        self.conn.execute("DELETE FROM collection_runs")
        add_run(self.conn, NOW - timedelta(hours=23, minutes=40), counts=counts)
        self.assertEqual(due_sources(self.conn, NOW)["due"], ["NVD", "OSV", "EUVD", "KEV", "CIRCL"])

    def test_atlas_monthly(self):
        add_run(self.conn, NOW - timedelta(days=27), counts={"ATLAS": 227})
        self.assertNotIn("ATLAS", due_sources(self.conn, NOW)["due"])
        self.assertIn("ATLAS", due_sources(self.conn, NOW + timedelta(days=1, minutes=1))["due"])
        self.assertEqual(FREQUENCIES["monthly"], timedelta(days=28))

    def test_weekly_every_seventh_night(self):
        add_run(self.conn, NOW - timedelta(days=6, hours=1), counts={"GitHub": 3, "ArXiv": 4, "CVE": 5})
        self.assertNotIn("GitHub", due_sources(self.conn, NOW)["due"])
        later = NOW + timedelta(days=1) - timedelta(minutes=20)  # 7th night, started a little earlier
        self.assertEqual([s for s in due_sources(self.conn, later)["due"] if PLANNED[s] == "weekly"],
                         ["GitHub", "ArXiv", "CVE"])

    def test_failed_source_stays_due_and_partial_run_counts_for_the_others(self):
        add_run(self.conn, NOW - timedelta(hours=2), status="partial",
                counts={"NVD": 0, "OSV": 12, "EUVD": 3, "KEV": 1800}, failed=["NVD"])
        self.assertEqual(due_sources(self.conn, NOW)["due"], [s for s in PLANNED if s not in ("OSV", "EUVD", "KEV")])

    def test_unfinished_or_failed_runs_do_not_count(self):
        add_run(self.conn, NOW - timedelta(hours=2), status="failed", counts={"NVD": 5})
        add_run(self.conn, NOW - timedelta(hours=1), status="running", counts={"OSV": 5})
        self.assertEqual(last_collected(self.conn), {})

    def test_latest_success_wins(self):
        add_run(self.conn, NOW - timedelta(days=3), counts={"NVD": 1})
        add_run(self.conn, NOW - timedelta(hours=3), counts={"NVD": 1})
        add_run(self.conn, NOW - timedelta(days=5), counts={"NVD": 1})
        self.assertEqual(last_collected(self.conn)["NVD"], (NOW - timedelta(hours=3)).isoformat())


class TestRunner(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "threats.db")
        self.logs = os.path.join(self.dir, "logs")
        conn = sqlite3.connect(self.db)
        add_run(conn, NOW - timedelta(days=2), counts={s: 1 for s in PLANNED})
        conn.close()
        self.calls = []

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def stub(self, failed=None, raises=None, prints=""):
        def run(only, db_path, trigger):
            self.calls.append({"only": only, "db_path": db_path, "trigger": trigger})
            if prints:
                print(prints)
            if raises:
                raise raises
            return {"failed_sources": failed or [], "source_counts": {s: 1 for s in only}}
        return run

    def main(self, run, *args):
        return R.main(["--db", self.db, *args], run=run, now=NOW, log_dir=self.logs)

    def log_text(self):
        files = sorted(os.listdir(self.logs))
        self.assertEqual(len(files), 1)
        self.assertTrue(files[0].startswith("collection_") and files[0].endswith(".log"))
        with open(os.path.join(self.logs, files[0]), encoding="utf-8") as f:
            return f.read()

    def test_collects_only_due_sources_and_logs(self):
        self.assertEqual(self.main(self.stub()), R.EXIT_OK)
        self.assertEqual(self.calls, [{"only": ["NVD", "OSV", "EUVD", "KEV", "CIRCL"], "db_path": self.db,
                                       "trigger": "scheduled"}])
        log = self.log_text()
        self.assertIn("Sources to collect: NVD, OSV, EUVD, KEV, CIRCL", log)
        self.assertIn("Exit code 0", log)

    def test_nothing_due_runs_nothing(self):
        conn = sqlite3.connect(self.db)
        add_run(conn, NOW - timedelta(hours=1), counts={s: 1 for s in PLANNED})
        conn.close()
        self.assertEqual(self.main(self.stub()), R.EXIT_OK)
        self.assertEqual(self.calls, [])
        self.assertIn("Nothing to collect", self.log_text())

    def test_dry_run_collects_nothing(self):
        self.assertEqual(self.main(self.stub(), "--dry-run"), R.EXIT_OK)
        self.assertEqual(self.calls, [])

    def test_failed_source_gives_exit_4(self):
        self.assertEqual(R.EXIT_SOURCE_FAILED, 4)
        self.assertEqual(self.main(self.stub(failed=["EUVD"])), 4)
        self.assertIn("SOURCE FAILED (exit 4): EUVD", self.log_text())

    def test_run_error_gives_exit_1(self):
        self.assertEqual(self.main(self.stub(raises=RuntimeError("boom"))), R.EXIT_FAILED)
        self.assertIn("FAILED (exit 1): RuntimeError: boom", self.log_text())

    def test_lock_taken_gives_exit_3_and_runs_nothing(self):
        # held by another live process of this host: the parent of the test process
        with open(lock_path(self.db), "w", encoding="utf-8") as f:
            json.dump({"pid": os.getppid(), "host": socket.gethostname(), "holder": "pipeline",
                       "since": "2026-12-23T02:00:00"}, f)
        self.assertEqual(self.main(self.stub()), 3)
        self.assertEqual(self.calls, [])
        self.assertIn("STOPPED (exit 3)", self.log_text())
        self.assertTrue(os.path.exists(lock_path(self.db)))  # someone else's lock is left alone

    def test_lock_released_after_the_run(self):
        self.main(self.stub())
        self.assertFalse(os.path.exists(lock_path(self.db)))

    def test_never_shows_a_key(self):
        # fake values, built in parts so that secret scanners do not flag the file
        secret = "-".join(["0f1e2d3c", "4b5a", "6978", "8796", "a5b4c3d2e1f0"])
        token = "github" + "_pat_" + "11ABCDEFG0123456789_" + "abcdefghijklmnopqrstuvwxyz"
        old = {k: os.environ.get(k) for k in ("NVD_API_KEY", "GITHUB_TOKEN")}
        os.environ["NVD_API_KEY"], os.environ["GITHUB_TOKEN"] = secret, "ghp_" + "x" * 36
        try:
            from io import StringIO
            from contextlib import redirect_stdout
            console = StringIO()
            with redirect_stdout(console):
                code = self.main(self.stub(prints=f"url ?apiKey={secret} token {token} {'ghp_' + 'x' * 36}",
                                           raises=RuntimeError(f"bad key {secret}")))
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.assertEqual(code, R.EXIT_FAILED)
        for out in (console.getvalue(), self.log_text()):
            self.assertNotIn(secret, out)
            self.assertNotIn(token, out)
            self.assertNotIn("ghp_" + "x" * 36, out)
            self.assertIn("apiKey=***", out)

    def test_short_values_are_not_masked(self):
        self.assertEqual(R.secret_values({"NVD_API_KEY": "abc", "HOME": "/home/someone", "X_TOKEN": "abcdef"}),
                         ["abcdef"])

    def test_never_overwrites_a_log(self):
        self.main(self.stub(), "--dry-run")
        self.main(self.stub(), "--dry-run")
        self.assertEqual(len(os.listdir(self.logs)), 2)


class TestWrappers(unittest.TestCase):
    def test_wrappers_call_the_runner_and_return_its_code(self):
        sh = open(os.path.join(ROOT, "scripts", "run_collection.sh"), encoding="utf-8").read()
        ps1 = open(os.path.join(ROOT, "scripts", "run_collection.ps1"), encoding="utf-8").read()
        self.assertTrue(sh.startswith("#!/bin/sh"))
        self.assertIn('exec "$PY" "$ROOT/scripts/run_collection.py" "$@"', sh)
        self.assertIn("'scripts\\run_collection.py') @args", ps1)
        self.assertIn("exit $LASTEXITCODE", ps1)
        for text in (sh, ps1):
            self.assertNotRegex(text, r"(?i)(api_?key|token)\s*=")

    def _run(self, cmd, python=None):
        env = dict(os.environ, ASIF_PYTHON=python or sys.executable)
        return subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)

    @unittest.skipUnless(shutil.which("sh") and os.name != "nt", "POSIX shell")
    def test_sh_wrapper_runs(self):
        r = self._run(["sh", os.path.join(ROOT, "scripts", "run_collection.sh"), "--help"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--dry-run", r.stdout)

    @unittest.skipUnless(shutil.which("sh") and os.name != "nt", "POSIX shell")
    def test_sh_wrapper_says_when_no_python_works(self):
        r = self._run(["sh", os.path.join(ROOT, "scripts", "run_collection.sh"), "--help"],
                      python=os.path.join(ROOT, "no-such-python"))
        self.assertEqual(r.returncode, 5)
        self.assertIn("no usable Python found", r.stderr)

    @unittest.skipUnless(os.name == "nt" and shutil.which("powershell"), "Windows PowerShell")
    def test_ps1_wrapper_says_when_no_python_works(self):
        r = self._run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                       os.path.join(ROOT, "scripts", "run_collection.ps1"), "--help"],
                      python=os.path.join(ROOT, "no-such-python.exe"))
        self.assertEqual(r.returncode, 5)
        self.assertIn("no usable Python found", r.stderr)

    def test_wrappers_skip_the_store_shortcut_and_check_dependencies(self):
        sh = open(os.path.join(ROOT, "scripts", "run_collection.sh"), encoding="utf-8").read()
        ps1 = open(os.path.join(ROOT, "scripts", "run_collection.ps1"), encoding="utf-8").read()
        self.assertIn(".venv/Scripts/python.exe", sh)
        self.assertIn("py -3", sh)
        self.assertIn("import sys, requests, dotenv", sh)
        self.assertIn("WindowsApps", ps1)
        self.assertIn("import sys, requests, dotenv", ps1)
        self.assertLess(sh.index(".venv/Scripts/python.exe"), sh.index("command -v py "))

    @unittest.skipUnless(os.name == "nt" and shutil.which("powershell"), "Windows PowerShell")
    def test_ps1_wrapper_runs(self):
        r = self._run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                       os.path.join(ROOT, "scripts", "run_collection.ps1"), "--help"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--dry-run", r.stdout)


class TestFreshness(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")

    def test_none_is_stale(self):
        self.assertEqual(L.freshness(self.conn, NOW),
                         {"last_success_at": None, "age_hours": None, "stale": True, "threshold_hours": 48})

    def test_threshold_48_hours(self):
        add_run(self.conn, NOW - timedelta(hours=47, minutes=59))
        self.assertFalse(L.freshness(self.conn, NOW)["stale"])
        self.assertTrue(L.freshness(self.conn, NOW + timedelta(minutes=2))["stale"])
        self.assertEqual(L.freshness(self.conn, NOW)["age_hours"], 48.0)

    def test_partial_run_is_not_a_success(self):
        add_run(self.conn, NOW - timedelta(days=3))
        add_run(self.conn, NOW - timedelta(hours=1), status="partial", counts={"NVD": 1}, failed=["EUVD"])
        f = L.freshness(self.conn, NOW)
        self.assertTrue(f["stale"])
        self.assertEqual(f["last_success_at"], (NOW - timedelta(days=3)).isoformat())

    def test_overview_carries_it(self):
        from core import stats
        from tests.test_views_stats import build_db
        tmp = tempfile.mkdtemp()
        try:
            db = os.path.join(tmp, "threats.db")
            build_db(db)
            conn = sqlite3.connect(db)
            add_run(conn, NOW - timedelta(hours=72))
            conn.close()
            conn = stats.connect_ro(db)
            try:
                f = stats.overview(conn, now=NOW)["tiles"]["collection_freshness"]
            finally:
                conn.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        self.assertEqual((f["stale"], f["age_hours"]), (True, 72.0))

if __name__ == "__main__":
    unittest.main()
