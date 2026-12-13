"""severity_none_2026_12: score 0.0 rows get severity "none" (official value kept)."""

import importlib.util
import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "severity_none_2026_12", os.path.join(ROOT, "scripts", "maintenance", "severity_none_2026_12.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:N"


def fake_get(url, params=None, headers=None, timeout=None):
    r = MagicMock()
    r.raise_for_status = MagicMock()
    r.json.return_value = {"vulnerabilities": [{"cve": {"id": params["cveId"], "metrics": {"cvssMetricV31": [
        {"type": "Secondary", "cvssData": {"vectorString": VECTOR, "baseScore": 0.0, "baseSeverity": "NONE"}}]}}}]}
    return r


class TestSeverityNone(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "threats.db")
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT, source TEXT, severity TEXT, "
                     "severity_source TEXT, cvss_score REAL, cvss_vector TEXT, severity_label TEXT, "
                     "is_synthetic INTEGER DEFAULT 0)")
        conn.executemany("INSERT INTO threats (threat_id, source, severity, severity_source, cvss_score, cvss_vector, "
                         "severity_label, is_synthetic) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", [
                             ("NVD-CVE-2026-55611", "NVD", "unknown", "cvss", 0.0, None, None, 0),
                             ("NVD-CVE-2026-1", "NVD", "unknown", "cvss", 0.0, "CVSS:3.1/KEEP", None, 0),
                             ("GHSA-h3h8-3v2v-rg7m", "GHSA", "unknown", "cvss_computed", 0.0, VECTOR, "LOW", 0),
                             ("NVD-CVE-2026-9", "NVD", "unknown", "cvss", 0.0, None, None, 1),     # synthetic
                             ("NVD-CVE-2026-2", "NVD", "medium", "cvss", 5.0, None, None, 0),
                             ("EUVD-2026-1", "EUVD", "unknown", "unknown", None, None, None, 0)])
        conn.commit()
        conn.close()
        self.logs = os.path.join(self.dir, "logs")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def rows(self):
        conn = sqlite3.connect(self.db)
        out = {r[0]: r[1:] for r in conn.execute(
            "SELECT threat_id, severity, severity_source, cvss_score, cvss_vector, severity_label FROM threats")}
        conn.close()
        return out

    def run_(self, **kw):
        return mod.run(self.db, get=MagicMock(side_effect=fake_get), sleep=lambda s: None, log_dir=self.logs, **kw)

    def test_dry_run_then_apply_then_nothing_left(self):
        before = self.rows()
        rep = self.run_()
        self.assertEqual(rep["selected"], 3)
        self.assertEqual(self.rows(), before)                                   # dry-run: read-only
        rep = self.run_(apply=True)
        self.assertEqual(rep["written"], 3)
        self.assertTrue(os.path.exists(rep["backup"]))
        got = self.rows()
        self.assertEqual(got["NVD-CVE-2026-55611"], ("none", "cvss", 0.0, VECTOR, "NONE"))
        self.assertEqual(got["NVD-CVE-2026-1"], ("none", "cvss", 0.0, "CVSS:3.1/KEEP", "NONE"))   # vector kept
        self.assertEqual(got["GHSA-h3h8-3v2v-rg7m"], ("none", "cvss_computed", 0.0, VECTOR, "LOW"))  # GHSA label kept
        for untouched in ("NVD-CVE-2026-9", "NVD-CVE-2026-2", "EUVD-2026-1"):
            self.assertEqual(got[untouched], before[untouched])
        self.assertEqual(self.run_(apply=True)["selected"], 0)                 # second pass at zero

    def test_without_network_only_the_severity_changes(self):
        rep = self.run_(apply=True, fetch=False)
        self.assertEqual(rep["written"], 3)
        self.assertEqual(self.rows()["NVD-CVE-2026-55611"], ("none", "cvss", 0.0, None, None))


if __name__ == "__main__":
    unittest.main()
