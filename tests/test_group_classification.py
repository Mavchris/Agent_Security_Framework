"""The reference of a duplicate group shows the most precise AI / agent
category of its group, with the row it comes from (core.group_classification,
2026-12-24). Temporary database, no network."""

import os
import shutil
import sqlite3
import tempfile
import unittest

from core import stats
from core.data_quality import ensure_columns, link_duplicates
from core.views import default_view
from pipeline.process import create_database

DESC = "Remote code execution in the agent tool runner."


class TestGroupClassification(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        create_database(self.db)
        self.conn = sqlite3.connect(self.db)
        ensure_columns(self.conn)

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def add(self, tid, source, cid, ai, ai_conf, ai_method, asi, score=None, sev_src="unknown"):
        self.conn.execute(
            "INSERT INTO threats (threat_id, title, description, source, item_type, canonical_id, ai_relevant, "
            "is_synthetic, severity, severity_source, cvss_score, weakness_class, weakness_method, "
            "weakness_confidence, ai_category, ai_method, ai_confidence, asi_category, asi_method, asi_confidence, "
            "classification_reason) VALUES (?, 't', ?, ?, 'vulnerability', ?, 1, 0, 'high', ?, ?, 'injection_code', "
            "'cwe_map', 'high', ?, ?, ?, ?, 'keywords', 'medium', 'weakness: x | ai: own reason')",
            (tid, DESC, source, cid, sev_src, score, ai, ai_method, ai_conf, asi))
        self.conn.commit()

    def row(self, tid):
        self.conn.row_factory = sqlite3.Row
        r = dict(self.conn.execute("SELECT * FROM threats WHERE threat_id = ?", (tid,)).fetchone())
        self.conn.row_factory = None
        return r

    def test_reference_shows_the_group_value_then_gives_it_back(self):
        # the EUVD twin is the reference (published CVSS score), but only the GHSA names prompt injection
        self.add("GHSA-aaaa-bbbb-cccc", "GHSA", "CVE-2026-1", "LLM01", "high", "keywords", "ASI02")
        self.add("EUVD-2026-1", "EUVD", "CVE-2026-1", "not_ai_specific", "low", "default", "not_agent_specific",
                 score=9.8, sev_src="cvss")
        r = link_duplicates(self.conn)
        self.conn.commit()
        self.assertEqual(r["group_classification"]["from_group"], {"ai": 1, "asi": 1})
        ref = self.row("EUVD-2026-1")
        self.assertIsNone(ref["duplicate_of"])
        self.assertEqual((ref["ai_category"], ref["ai_method"], ref["ai_confidence"], ref["ai_origin"]),
                         ("LLM01", "group", "high", "GHSA-aaaa-bbbb-cccc"))
        self.assertEqual((ref["asi_category"], ref["asi_method"], ref["asi_origin"]),
                         ("ASI02", "group", "GHSA-aaaa-bbbb-cccc"))
        self.assertEqual(ref["classification_reason"], "weakness: x | ai: own reason")   # its own text stays
        # the page counts the group as AI-specific
        ro = stats.connect_ro(self.db)
        self.assertEqual(stats.overview(ro, default_view())["tiles"]["vulnerabilities_ai_specific"], 1)
        ro.close()
        # idempotent
        self.assertEqual(link_duplicates(self.conn)["group_classification"]["rows_changed"], 0)
        # the group comes apart: the EUVD row gets back what the rules give for it
        self.conn.execute("UPDATE threats SET canonical_id = 'CVE-2026-9' WHERE threat_id = 'GHSA-aaaa-bbbb-cccc'")
        link_duplicates(self.conn)
        self.conn.commit()
        own = self.row("EUVD-2026-1")
        self.assertNotEqual(own["ai_method"], "group")
        self.assertIsNone(own["ai_origin"])
        self.assertNotEqual(own["asi_method"], "group")
        self.assertIsNone(own["asi_origin"])

    def test_never_over_a_manual_or_a_specific_value(self):
        self.add("GHSA-aaaa-bbbb-cccc", "GHSA", "CVE-2026-1", "LLM01", "high", "keywords", "ASI02")
        self.add("EUVD-2026-1", "EUVD", "CVE-2026-1", "not_ai_specific", "high", "manual", "not_agent_specific",
                 score=9.8, sev_src="cvss")
        self.add("GHSA-dddd-eeee-ffff", "GHSA", "CVE-2026-2", "LLM01", "high", "native", "ASI01")
        self.add("EUVD-2026-2", "EUVD", "CVE-2026-2", "LLM05", "low", "keywords", "ASI05", score=9.8, sev_src="cvss")
        link_duplicates(self.conn)
        self.conn.commit()
        manual = self.row("EUVD-2026-1")
        self.assertEqual((manual["ai_category"], manual["ai_method"]), ("not_ai_specific", "manual"))
        self.assertEqual(manual["asi_method"], "group")             # the other axis is not manual
        specific = self.row("EUVD-2026-2")                          # two specific values: never traded
        self.assertEqual((specific["ai_category"], specific["asi_category"]), ("LLM05", "ASI05"))
        self.assertIsNone(specific["ai_origin"])

    def test_rule_drift_counts_group_values_apart(self):
        self.add("GHSA-aaaa-bbbb-cccc", "GHSA", "CVE-2026-1", "LLM01", "high", "keywords", "ASI02")
        self.add("EUVD-2026-1", "EUVD", "CVE-2026-1", "not_ai_specific", "low", "default", "not_agent_specific",
                 score=9.8, sev_src="cvss")
        link_duplicates(self.conn)
        self.conn.commit()
        ro = stats.connect_ro(self.db)
        d = stats.rule_drift(ro)
        ro.close()
        self.assertEqual((d["ai"]["group"], d["asi"]["group"]), (1, 1))


if __name__ == "__main__":
    unittest.main()
