"""
scripts/init_databases.py, run for real in a temporary data folder
(ASIF_DATA_DIR), with a console that can only encode ASCII and without
PYTHONUTF8: the emoji of create_database() crashed it on a cp1252 console.
"""

import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "init_databases.py"

EXPECTED = {
    "threats.db": {"threats", "collection_runs", "registered_agents", "scan_results",
                   "agent_components", "affected_ranges", "range_checks"},
    "auth.db": {"api_keys"},
    "monitoring.db": {"monitoring_logs", "monitoring_alerts"},
}


def _run(data_dir, log_dir, cwd):
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    env.update(PYTHONUTF8="0", PYTHONIOENCODING="ascii:strict",
               ASIF_DATA_DIR=data_dir, ASIF_LOG_DIR=log_dir)
    return subprocess.run([sys.executable, str(SCRIPT)], cwd=cwd, env=env,
                          capture_output=True, timeout=300)


def _tables(path):
    conn = sqlite3.connect(path)
    try:
        return {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")}
    finally:
        conn.close()


class TestInitDatabases(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.data = os.path.join(cls.tmp.name, "data")
        cls.logs = os.path.join(cls.tmp.name, "logs")
        # Run from another folder: the table scripts default to a relative
        # data/ path, which must not be where anything lands.
        cls.cwd = os.path.join(cls.tmp.name, "elsewhere")
        os.makedirs(cls.cwd)
        cls.first = _run(cls.data, cls.logs, cls.cwd)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_runs_on_an_ascii_only_console(self):
        self.assertEqual(self.first.returncode, 0, self.first.stderr.decode("ascii", "replace"))
        self.first.stdout.decode("ascii")  # raises if anything else was printed

    def test_creates_every_table_in_the_data_folder(self):
        for name, tables in EXPECTED.items():
            path = os.path.join(self.data, name)
            self.assertTrue(os.path.isfile(path), name)
            self.assertLessEqual(tables, _tables(path), name)

    def test_affected_ranges_starts_empty(self):
        conn = sqlite3.connect(os.path.join(self.data, "threats.db"))
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM affected_ranges").fetchone()[0], 0)
        finally:
            conn.close()

    def test_second_run_keeps_existing_rows(self):
        db = os.path.join(self.data, "threats.db")
        conn = sqlite3.connect(db)
        conn.execute("INSERT INTO threats (threat_id, title, source) VALUES ('T-INIT-1', 'kept', 'TEST')")
        conn.commit()
        conn.close()

        second = _run(self.data, self.logs, self.cwd)
        self.assertEqual(second.returncode, 0, second.stderr.decode("ascii", "replace"))
        conn = sqlite3.connect(db)
        try:
            self.assertEqual(conn.execute("SELECT title FROM threats WHERE threat_id = 'T-INIT-1'").fetchall(),
                             [("kept",)])
        finally:
            conn.close()

    def test_writes_nothing_outside_the_data_folder(self):
        self.assertEqual(os.listdir(self.cwd), [])


if __name__ == "__main__":
    unittest.main()
