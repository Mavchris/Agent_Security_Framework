"""Console of the pipeline: step 2 no longer prints the threat_type
distribution (a legacy field); step 3 prints the three axes of the new rows."""

import inspect
import io
import os
import sqlite3
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pipeline import process as P  # noqa: E402


class TestAxesSummary(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("CREATE TABLE threats (threat_id TEXT, weakness_class TEXT, ai_category TEXT, "
                          "asi_category TEXT)")
        rows = [("A", "injection", "LLM01", "ASI01"), ("B", "injection", "not_ai_specific", "not_agent_specific"),
                ("C", "xss", "not_ai_specific", None), ("OLD", "other", "LLM03", "ASI04")]
        self.conn.executemany("INSERT INTO threats VALUES (?,?,?,?)", rows)

    def test_counts_only_the_given_rows(self):
        s = P.axes_summary(self.conn, ["A", "B", "C"])
        self.assertEqual(s["weakness_class"], [("injection", 2), ("xss", 1)])
        self.assertEqual(s["ai_category"], [("not_ai_specific", 2), ("LLM01", 1)])
        self.assertEqual(s["asi_category"], [("ASI01", 1), ("not_agent_specific", 1), ("unclassified", 1)])

    def test_printed_with_titles_and_shares(self):
        out = io.StringIO()
        with redirect_stdout(out):
            P.print_axes_summary(P.axes_summary(self.conn, ["A", "B", "C"]), top=1)
        text = out.getvalue()
        for title in ("Weakness class (CWE), new rows (3)", "OWASP LLM 2025", "OWASP Agentic 2026"):
            self.assertIn(title, text)
        self.assertIn("injection", text)
        self.assertIn("66.7%", text)
        self.assertIn("1 other values", text)

    def test_step_2_says_threat_type_is_legacy(self):
        src = inspect.getsource(P._run_pipeline)
        self.assertIn("threat_type is a legacy field", src)
        self.assertNotIn("types_count", src)
        self.assertIn("print_axes_summary(axes_summary(conn, new_ids))", src)


if __name__ == "__main__":
    unittest.main()
