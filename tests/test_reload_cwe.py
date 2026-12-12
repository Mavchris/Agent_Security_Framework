"""reload_cwe_2026_12: dry run read-only, live trial first, EUVD via its CVE
alias, cache reuse, idempotent apply - temporary database, network mocked."""

import importlib.util
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

_spec = importlib.util.spec_from_file_location(
    "reload_cwe", Path(__file__).resolve().parent.parent / "scripts" / "maintenance" / "reload_cwe_2026_12.py")
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)

NVD_CWES = {"CVE-2026-0001": ["CWE-89", "NVD-CWE-noinfo"], "CVE-2026-0002": [], "CVE-2026-0003": ["CWE-918"]}
OSV_CWES = {"GHSA-aaaa-bbbb-cccc": ["CWE-502"]}


def _resp(payload, status=200):
    r = MagicMock(status_code=status)
    r.json.return_value = payload
    r.raise_for_status = MagicMock()
    return r


def fake_get(url, params=None, headers=None, timeout=None):
    if "nvd.nist.gov" in url:
        cve = params["cveId"]
        if cve not in NVD_CWES:
            return _resp({"vulnerabilities": []})
        weak = [{"description": [{"lang": "en", "value": v}]} for v in NVD_CWES[cve]]
        return _resp({"vulnerabilities": [{"cve": {"id": cve, "weaknesses": weak}}]})
    oid = url.rsplit("/", 1)[1]
    if oid not in OSV_CWES:
        return _resp({}, status=404)
    return _resp({"id": oid, "database_specific": {"cwe_ids": OSV_CWES[oid]}})


class TestReloadCWE(unittest.TestCase):
    ROWS = [
        ("NVD-CVE-2026-0001", "NVD", None, 0),
        ("NVD-CVE-2026-0002", "NVD", None, 0),
        ("GHSA-aaaa-bbbb-cccc", "GHSA", None, 0),
        ("EUVD-2026-1", "EUVD", '["EUVD-2026-1", "CVE-2026-0003"]', 0),
        ("EUVD-2026-2", "EUVD", '["EUVD-2026-2"]', 0),                  # no CVE alias
        ("CVE-2024-1001", "CVE", None, 1),                              # synthetic: never touched
        ("ATLAS-AML.T0051", "MITRE ATLAS", None, 0),                    # not a CWE source
    ]

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        self.logs = os.path.join(self.tmp, "logs")
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT UNIQUE, source TEXT, "
                     "cve_aliases TEXT, is_synthetic BOOLEAN)")
        conn.executemany("INSERT INTO threats (threat_id, source, cve_aliases, is_synthetic) VALUES (?,?,?,?)",
                         self.ROWS)
        conn.commit()
        conn.close()
        self.get = MagicMock(side_effect=fake_get)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_(self, **kw):
        return mod.reload_cwe(self.db, get=self.get, sleep=lambda s: None, log_dir=self.logs, **kw)

    def cwe(self):
        conn = sqlite3.connect(self.db)
        rows = dict(conn.execute("SELECT threat_id, cwe_ids FROM threats"))
        conn.close()
        return rows

    def test_dry_run_is_read_only(self):
        rep = self.run_()
        self.assertEqual(rep["status"], "dry-run")
        conn = sqlite3.connect(self.db)
        cols = [r[1] for r in conn.execute("PRAGMA table_info(threats)")]
        conn.close()
        self.assertNotIn("cwe_ids", cols)
        self.assertEqual(rep["counts"], {"with_cwe": 3, "none_published": 1, "no_lookup_id": 1})

    def test_apply_writes_json_and_is_idempotent(self):
        rep = self.run_(apply=True)
        self.assertTrue(os.path.exists(rep["backup"]))
        got = self.cwe()
        self.assertEqual(got["NVD-CVE-2026-0001"], '["CWE-89"]')          # noinfo dropped
        self.assertEqual(got["NVD-CVE-2026-0002"], "[]")                  # looked up, none
        self.assertEqual(got["GHSA-aaaa-bbbb-cccc"], '["CWE-502"]')
        self.assertEqual(got["EUVD-2026-1"], '["CWE-918"]')               # via its CVE alias
        self.assertIsNone(got["EUVD-2026-2"])
        self.assertIsNone(got["CVE-2024-1001"])
        self.assertIsNone(got["ATLAS-AML.T0051"])
        self.assertEqual(self.run_(apply=True)["selected"], 1)            # only the EUVD without alias left

    def test_trial_error_aborts_without_writing(self):
        self.get.side_effect = ConnectionError("down")
        rep = self.run_(apply=True)
        self.assertEqual(rep["status"], "aborted_after_trial")
        self.assertFalse([f for f in os.listdir(self.tmp) if f.endswith(".bak")])
        with open(rep["log"], encoding="utf-8") as f:
            self.assertEqual(json.load(f)["trial"][0]["status"], "error")

    def test_cache_is_used_after_the_live_trial(self):
        cache = os.path.join(self.tmp, "cache.json")
        with open(cache, "w", encoding="utf-8") as f:
            json.dump({"NVD-CVE-2026-0002": {"cwes": ["CWE-79"]}}, f)
        rep = self.run_(cache_path=cache, trial=0)
        by = {r["threat_id"]: r for r in rep["results"]}
        self.assertEqual((by["NVD-CVE-2026-0002"]["from"], by["NVD-CVE-2026-0002"]["cwes"]), ("cache", ["CWE-79"]))
        self.assertEqual(by["NVD-CVE-2026-0001"]["from"], "live")
        with open(cache, encoding="utf-8") as f:
            self.assertIn("NVD-CVE-2026-0001", json.load(f))             # new lookups saved for --apply


if __name__ == "__main__":
    unittest.main()
