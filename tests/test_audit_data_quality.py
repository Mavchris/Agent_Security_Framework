"""
Tests for scripts/maintenance/audit_data_quality.py (read-only audit).
Runs on a temporary database, never on data/threats.db.
"""

import hashlib
import importlib.util
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "maintenance" / "audit_data_quality.py"
spec = importlib.util.spec_from_file_location("audit_data_quality", SCRIPT)
audit_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit_mod)

ROWS = [
    # threat_id, title, description, threat_type, severity, source, url, ai_relevant
    ("EUVD-1", "EUVD-1: vLLM bug", "Fixes CVE-2026-1111 in vLLM", "other", "high", "EUVD", "", 1),
    ("NVD-CVE-2026-1111", "CVE-2026-1111", "same bug", "other", "unknown", "NVD", "", 0),
    ("ARX-2412.00001v1", "Prompt injection study", "LLM", "prompt_injection", "medium", "ArXiv", "", 1),
    ("ARX-2024-001", "Seed paper", "fake", "prompt_injection", "high", "ArXiv", "", 1),
    ("CENSYS-1", "Exposed key", "x", "sensitive_info_disclosure", "critical", "Censys", "", 1),
    ("CTI-CTI-001", "APT", "x", "other", "high", "OpenCTI", "", 0),
    ("BDU-1", "Same generic title", "a", "other", "high", "FSTEC", "", 0),
    ("BDU-2", "Same  generic TITLE!", "b", "other", "low", "FSTEC", "", 0),
]


class TestAudit(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.db = os.path.join(cls.tmp, "threats.db")
        conn = sqlite3.connect(cls.db)
        conn.execute("""CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT UNIQUE,
            title TEXT, description TEXT, threat_type TEXT, severity TEXT, source TEXT, url TEXT,
            collected_at TIMESTAMP, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ai_relevant BOOLEAN, title_translated TEXT, description_translated TEXT)""")
        conn.executemany(
            "INSERT INTO threats (threat_id, title, description, threat_type, severity, source, url,"
            " ai_relevant, collected_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '2026-12-10T10:00:00')", ROWS)
        conn.commit()
        conn.close()
        with open(cls.db, "rb") as f:
            cls.digest = hashlib.sha256(f.read()).hexdigest()
        cls.rep = audit_mod.audit(cls.db, cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_database_untouched(self):
        with open(self.db, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), self.digest)

    def test_readonly_connection_refuses_writes(self):
        conn = audit_mod.connect_readonly(self.db)
        with self.assertRaises(sqlite3.OperationalError):
            conn.execute("DELETE FROM threats")
        conn.close()

    def test_distributions_and_other_share(self):
        self.assertEqual(self.rep["total_rows"], len(ROWS))
        self.assertEqual(self.rep["distributions"]["ai_relevant"], {"true": 4, "false": 4})
        self.assertEqual(self.rep["other_share"]["ai_relevant"]["other"], 1)
        self.assertEqual(self.rep["other_share"]["not_relevant"]["other_pct"], 100.0)

    def test_severity_provenance(self):
        prov = self.rep["severity_provenance"]
        self.assertEqual(prov["ArXiv"]["kind"], "not_applicable")
        self.assertEqual(prov["NVD"]["unknown_pct"], 100.0)
        self.assertEqual(prov["Censys"]["kind"], "manual")

    def test_cross_source_cve_duplicate(self):
        dup = self.rep["duplicates"]
        self.assertEqual(dup["cve_ids_across_sources"], 1)
        self.assertEqual(dup["cross_source_pairs"], {"EUVD + NVD": 1})
        self.assertEqual(dup["same_normalized_title_groups"], 1)

    def test_synthetic_rows(self):
        syn = self.rep["synthetic_rows"]
        self.assertEqual(syn["rows"], 3)  # ARX-2024-001, Censys, OpenCTI (any id format)

    def test_no_publication_date_column(self):
        self.assertFalse(self.rep["dates"]["publication_date_column_in_db"])
        self.assertEqual(self.rep["dates"]["rows_with_publication_date"], 0)

    def test_sample_is_seeded_and_limited_to_ai_relevant_other(self):
        again = audit_mod.audit(self.db, self.tmp)
        self.assertEqual(again["sample_other_ai_relevant"], self.rep["sample_other_ai_relevant"])
        self.assertEqual([i["threat_id"] for i in self.rep["sample_other_ai_relevant"]["items"]], ["EUVD-1"])


if __name__ == "__main__":
    unittest.main()
