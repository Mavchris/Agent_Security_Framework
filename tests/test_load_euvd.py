"""scripts/maintenance/load_euvd_2026_12.py: trial on a sample read back,
full pass, second pass at zero, integrity check, log; the dry run works on a
copy and leaves the database untouched; the duplicate group gets the
classification of its most precise row. Temporary database, no network."""

import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from core.data_quality import ensure_columns
from pipeline.process import create_database
from tests.test_enrichment import NVD, fake_get
from tests.test_pipeline import _make_threat

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load():
    spec = importlib.util.spec_from_file_location(
        "load_euvd", os.path.join(ROOT, "scripts", "maintenance", "load_euvd_2026_12.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _records():
    return [_make_threat("EUVD", i, threat_id=f"EUVD-2026-{i}", severity="high", severity_source="cvss",
                         cvss_score=9.8, published="2026-11-02", cve_aliases=[f"CVE-2026-100{i}"],
                         description="Cross-site scripting in the chat UI of an LLM application.")
            for i in range(1, 4)]


class TestLoadEuvd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        self.logs = os.path.join(self.tmp, "logs")
        create_database(self.db)
        c = sqlite3.connect(self.db)
        ensure_columns(c)
        # a GHSA advisory of CVE-2026-1001 that names prompt injection: its EUVD twin (CVSS 9.8) will lead the group
        c.execute("INSERT INTO threats (threat_id, title, description, source, item_type, canonical_id, ai_relevant, "
                  "is_synthetic, severity, severity_source, weakness_class, weakness_method, weakness_confidence, "
                  "ai_category, ai_method, ai_confidence, asi_category, asi_method, asi_confidence) VALUES "
                  "('GHSA-aaaa-bbbb-cccc', 't', 'prompt injection in the agent', 'GHSA', 'vulnerability', "
                  "'CVE-2026-1001', 1, 0, 'high', 'unknown', 'injection_code', 'cwe_map', 'high', 'LLM01', "
                  "'keywords', 'high', 'ASI02', 'ai_map', 'medium')")
        c.commit()
        c.close()
        self.nvd = {f"CVE-2026-100{i}": {"cwes": ["CWE-79"], "cpes": []} for i in range(1, 4)}
        self.mod = _load()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_it(self, apply):
        cwd = os.getcwd()
        os.chdir(self.tmp)     # the pipeline writes its raw dump under data/ of the working folder
        try:
            with patch.dict(NVD, self.nvd), patch("core.enrichment.time.sleep"):
                return self.mod.run(self.db, apply, records=_records(), log_dir=self.logs, enrich_get=fake_get)
        finally:
            os.chdir(cwd)

    def test_dry_run_leaves_the_database(self):
        with open(self.db, "rb") as f:
            before = hashlib.sha256(f.read()).hexdigest()
        r = self.run_it(apply=False)
        with open(self.db, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), before)
        self.assertEqual(r["full"]["inserted"], 0)            # the trial already stored the 3 records
        self.assertEqual(r["trial"]["result"]["inserted"], 3)

    def test_apply(self):
        r = self.run_it(apply=True)
        self.assertTrue(os.path.exists(r["backup"]))
        self.assertEqual(r["new"], 3)
        self.assertEqual([x["threat_id"] for x in r["trial"]["rows"]], ["EUVD-2026-1", "EUVD-2026-2", "EUVD-2026-3"])
        self.assertEqual(r["second_pass"]["inserted"], 0)
        self.assertEqual(r["integrity_check"], "ok")
        with open(r["log"], encoding="utf-8") as f:
            self.assertEqual(json.load(f)["second_pass"]["inserted"], 0)
        c = sqlite3.connect(self.db)
        try:
            ref = c.execute("SELECT duplicate_of, ai_category, ai_method, ai_origin FROM threats "
                            "WHERE threat_id = 'EUVD-2026-1'").fetchone()
        finally:
            c.close()
        self.assertEqual(ref, (None, "LLM01", "group", "GHSA-aaaa-bbbb-cccc"))
        self.assertEqual(r["view_after"]["vulnerabilities_ai_specific"], 1)


if __name__ == "__main__":
    unittest.main()
