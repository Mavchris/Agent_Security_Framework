"""reload_euvd_aliases_2026_12: CVE alias read back from the EUVD record, duplicates
linked the normal way (temporary database, network mocked)."""

import importlib.util
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from core.data_quality import ensure_columns

ROOT = Path(__file__).resolve().parent.parent


def _load():
    spec = importlib.util.spec_from_file_location(
        "reload_euvd_aliases_2026_12", ROOT / "scripts" / "maintenance" / "reload_euvd_aliases_2026_12.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def answer(aliases, status=200):
    r = MagicMock(status_code=status)
    r.json.return_value = {"id": "x", "aliases": aliases}
    return r


class TestEuvdAliases(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT UNIQUE, title TEXT, "
                     "description TEXT, source TEXT)")
        ensure_columns(conn)
        conn.executemany("INSERT INTO threats (threat_id, title, source, cve_aliases, canonical_id, cvss_score, "
                         "is_synthetic) VALUES (?,?,?,?,?,?,?)", [
                             ("NVD-CVE-2026-18655", "CVE-2026-18655: x", "NVD", '["CVE-2026-18655"]',
                              "CVE-2026-18655", 7.5, 0),
                             ("EUVD-2026-52406", "EUVD-2026-52406: x", "EUVD", None, None, None, 0),
                             ("EUVD-2026-1", "EUVD-2026-1: y", "EUVD", None, None, None, 0),
                             ("EUVD-2026-2", "EUVD-2026-2: z", "EUVD", None, None, None, 1),
                         ])
        conn.commit()
        conn.close()
        self.mod = _load()
        self.logs = os.path.join(self.tmp, "logs")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def q(self, sql):
        conn = sqlite3.connect(self.db)
        out = conn.execute(sql).fetchall()
        conn.close()
        return out

    def get_for(self, mapping):
        return lambda url, params, timeout: mapping[params["id"]]

    def test_dry_run_simulates_the_link_and_writes_nothing(self):
        get = self.get_for({"EUVD-2026-52406": answer("CVE-2026-18655\n"), "EUVD-2026-1": answer("")})
        rep = self.mod.run(self.db, get=get, sleep=lambda s: None, log_dir=self.logs)
        self.assertEqual(rep["selected"], 2)                        # the synthetic row is left out
        self.assertEqual(rep["status"]["ok"], 1)
        self.assertEqual(rep["status"]["none"], 1)
        self.assertEqual([(c["threat_id"], c["duplicate_of"][1]) for c in rep["duplicate_of_changes"]],
                         [("EUVD-2026-52406", "NVD-CVE-2026-18655")])
        self.assertEqual(self.q("SELECT COUNT(*) FROM threats WHERE duplicate_of IS NOT NULL")[0][0], 0)
        self.assertEqual(self.q("SELECT cve_aliases FROM threats WHERE threat_id='EUVD-2026-52406'")[0][0], None)

    def test_apply_links_then_second_pass_selects_nothing_new(self):
        get = self.get_for({"EUVD-2026-52406": answer("CVE-2026-18655\n")})
        rep = self.mod.run(self.db, apply=True, ids=["EUVD-2026-52406"], get=get, sleep=lambda s: None,
                           log_dir=self.logs)
        self.assertTrue(os.path.exists(rep["backup"]))
        self.assertTrue(os.path.exists(rep["log"]))
        row = self.q("SELECT t.cve_aliases, t.canonical_id, r.threat_id FROM threats t "
                     "LEFT JOIN threats r ON r.id = t.duplicate_of WHERE t.threat_id='EUVD-2026-52406'")[0]
        self.assertEqual((json.loads(row[0]), row[1], row[2]),
                         (["CVE-2026-18655"], "CVE-2026-18655", "NVD-CVE-2026-18655"))
        self.assertEqual(self.q("SELECT COUNT(*) FROM threats")[0][0], 4)           # nothing deleted
        again = self.mod.run(self.db, ids=["EUVD-2026-52406"], get=get, sleep=lambda s: None)
        self.assertEqual(again["selected"], 0)
        self.assertEqual(again["missing_ids"], ["EUVD-2026-52406"])

    def test_errors_and_budget_leave_rows_untouched(self):
        get = self.get_for({"EUVD-2026-52406": answer("", status=503)})
        rep = self.mod.run(self.db, apply=True, max_calls=1, get=get, sleep=lambda s: None)
        self.assertEqual(rep["status"]["error"], 1)
        self.assertEqual(rep["status"]["budget"], 1)
        self.assertNotIn("backup", rep)
        self.assertEqual(self.q("SELECT COUNT(*) FROM threats WHERE cve_aliases IS NOT NULL")[0][0], 1)


if __name__ == "__main__":
    unittest.main()
