"""reload_affected_ranges_2026_12: fetch into a resumable cache (fake
network), dry run writes nothing, --apply inserts once and the second pass
inserts 0, coverage counts a row covered through its duplicate group."""

import importlib.util
import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock

from core.data_quality import ensure_columns
from pipeline.process import create_database
from tests.test_affected_ranges import NVD, OSV

_spec = importlib.util.spec_from_file_location(
    "reload_ranges", os.path.join(os.path.dirname(__file__), "..", "scripts", "maintenance",
                                  "reload_affected_ranges_2026_12.py"))
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)


def _resp(payload, status=200):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = payload
    r.raise_for_status = MagicMock() if status < 400 else MagicMock(side_effect=RuntimeError(status))
    return r


class Net:
    def __init__(self):
        self.calls = []

    def get(self, url, params=None, headers=None, timeout=None):
        self.calls.append(url if params is None else params["cveId"])
        if "nvd.nist.gov" in url:
            return _resp({"vulnerabilities": [{"cve": {**NVD, "id": params["cveId"]}}]}
                         if params["cveId"] == "CVE-2026-0001" else {"vulnerabilities": []})
        if "cveawg" in url:
            return _resp({}, 404)
        if "osv.dev/v1/vulns/" in url:
            return _resp(OSV)
        raise AssertionError(url)

    def post(self, url, json=None, timeout=None):
        return _resp({"vulns": []})  # package queries find nothing: the per-id fallback is used


class TestReload(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        create_database(self.db)
        c = sqlite3.connect(self.db)
        ensure_columns(c)
        rows = [("GHSA-xxxx-yyyy-zzzz", "GHSA", "CVE-2026-0001", None),
                ("NVD-CVE-2026-0001", "NVD", "CVE-2026-0001", None),
                ("EUVD-2026-5", "EUVD", "CVE-2026-0001", 2),
                ("NVD-CVE-2026-0009", "NVD", "CVE-2026-0009", None)]
        for tid, src, cid, dup in rows:
            c.execute("INSERT INTO threats (threat_id, title, description, source, item_type, canonical_id, "
                      "duplicate_of, ai_relevant, is_synthetic, severity) VALUES (?, 't', 'd', ?, 'vulnerability', "
                      "?, ?, 1, 0, 'high')", (tid, src, cid, dup))
        c.commit()
        c.close()
        self.net = Net()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_it(self, **kw):
        return R.run(self.db, cache_dir=os.path.join(self.tmp, "cache"), log_dir=os.path.join(self.tmp, "logs"),
                     get=self.net.get, post=self.net.post, sleep=lambda s: None, out=lambda *a: None, **kw)

    def test_dry_run_then_apply_then_zero(self):
        osv_ids, attach = R.targets(sqlite3.connect(self.db))
        self.assertEqual(attach, {"CVE-2026-0001": "NVD-CVE-2026-0001", "CVE-2026-0009": "NVD-CVE-2026-0009"})
        dry = self.run_it()
        c = sqlite3.connect(self.db)
        # create_database() makes the (empty) table since 2026-12-28; the dry run writes nothing in it
        self.assertEqual(c.execute("SELECT COUNT(*) FROM affected_ranges").fetchone()[0], 0)
        c.close()
        cov = dry["coverage"]["all_real_vulnerabilities"]
        # the three rows of CVE-2026-0001 are covered through their group; CVE-2026-0009 has no record
        self.assertEqual((cov["rows"], cov["covered"]), (4, 3))
        self.assertEqual(cov["by_source"]["EUVD"]["covered"], 1)
        calls = len(self.net.calls)
        again = self.run_it()  # everything in the cache: no new call
        self.assertEqual(len(self.net.calls), calls)
        self.assertEqual(again["coverage"], dry["coverage"])
        applied = self.run_it(apply=True, do_fetch=False, trial=1)
        trial = applied["trial"]
        self.assertEqual(len(trial["threats"]), 1)
        self.assertEqual((trial["inserted"], trial["read_back"], trial["second_pass_inserted"]),
                         (trial["ranges"], trial["ranges"], 0))
        self.assertGreater(trial["ranges"], 0)
        # the trial first, then the rest: everything once
        self.assertEqual(trial["inserted"] + applied["inserted"], dry["coverage"]["ranges"]["rows"])
        self.assertEqual(applied["second_pass_inserted"], 0)
        self.assertEqual(applied["integrity_check"], "ok")
        self.assertTrue(os.path.exists(applied["backup"]))
        c = sqlite3.connect(self.db)
        srcs = dict(c.execute("SELECT source, COUNT(*) FROM affected_ranges GROUP BY source").fetchall())
        self.assertEqual(c.execute("SELECT COUNT(*) FROM threats").fetchone()[0], 4)
        c.close()
        self.assertEqual(set(srcs), {"osv", "nvd"})


if __name__ == "__main__":
    unittest.main()
