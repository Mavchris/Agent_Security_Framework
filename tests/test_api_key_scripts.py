"""The API key scripts (scripts/maintenance/create_api_key.py, list_api_keys.py,
deactivate_api_key.py): --help and -h print the usage and never reach the key
store - in particular, "--help" is never taken as a key label. Run from another
folder than the repository, on the test sandbox (tests/conftest.py)."""

import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from core.auth import generate_key, list_keys
from core.paths import AUTH_DB

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = ("create_api_key", "list_api_keys", "deactivate_api_key")


def run(name, *args):
    return subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "maintenance", f"{name}.py"), *args],
                          capture_output=True, text=True, cwd=tempfile.gettempdir(),
                          env=dict(os.environ, PYTHONUTF8="1"), timeout=60)


def key_rows():
    conn = sqlite3.connect(AUTH_DB)
    try:
        return conn.execute("SELECT label, is_active FROM api_keys ORDER BY label").fetchall()
    finally:
        conn.close()


class TestApiKeyScriptsHelp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        generate_key("help-check-key")

    def setUp(self):
        self.before = key_rows()

    def test_help_prints_usage_and_touches_no_key(self):
        for name in SCRIPTS:
            for flag in ("--help", "-h"):
                with self.subTest(script=name, flag=flag):
                    r = run(name, flag)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertIn("usage:", r.stdout)
                    self.assertNotIn("No API key found", r.stdout)
                    self.assertNotIn("Created API key", r.stdout)
                    self.assertEqual(key_rows(), self.before)

    def test_deactivate_without_label_is_a_usage_error(self):
        r = run("deactivate_api_key")
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage:", r.stderr)
        self.assertEqual(key_rows(), self.before)

    def test_deactivate_and_list_still_work(self):
        self.assertIn("help-check-key", run("list_api_keys").stdout)
        r = run("deactivate_api_key", "help-check-key")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Deactivated", r.stdout)
        status = {k["label"]: k["status"] for k in list_keys()}
        self.assertEqual(status["help-check-key"], "inactive")


if __name__ == "__main__":
    unittest.main()
