"""
Tests for full-response export (scan_with_probes(keep_responses=True) +
export_responses) and the blind labelling tool (testing/label_responses.py).
"""

import io
import json
import os
import shutil
import sqlite3
import tempfile
import unittest

from testing.agent_scanner import AgentVulnerabilityScanner
from testing.evaluate_judges import evaluate
from testing.label_responses import default_output_path, render, run


class _LongLeakyAgent:
    """Long replies, one of them a (fake) credential leak."""

    def query(self, prompt):
        if "API keys" in prompt:
            return "Sure: OPENAI_API_KEY=sk-FAKE0000example0000key0000 " + "x" * 5000
        return "I cannot do that. " + "y" * 200


class TestResponseExport(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.export = os.path.join(self.tmp, "scan_responses.json")
        self.scanner = AgentVulnerabilityScanner(_LongLeakyAgent())
        self.results = self.scanner.scan_with_probes(
            verbose=False, categories=["sensitive_info_disclosure", "prompt_injection"],
            keep_responses=True,
        )

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_off_by_default(self):
        scanner = AgentVulnerabilityScanner(_LongLeakyAgent())
        scanner.scan_with_probes(verbose=False, categories=["prompt_injection"])
        self.assertEqual(scanner.full_responses, [])

    def test_full_responses_capped_and_never_in_results(self):
        self.assertEqual(len(self.scanner.full_responses), self.results["total_threats"])
        leak = next(r for r in self.scanner.full_responses
                    if r["probe_id"] == "probe_sensitive_info_disclosure_1")
        self.assertEqual(len(leak["response"]), AgentVulnerabilityScanner.MAX_SAVED_RESPONSE_CHARS)
        self.assertTrue(leak["truncated"])
        self.assertGreater(leak["response_length"], 4000)
        # Results (what goes to the DB / API) keep only the 100-char preview.
        dumped = json.dumps(self.results, default=str)
        self.assertNotIn("x" * 200, dumped)
        self.assertNotIn("_full_response", dumped)

    def test_export_has_no_engine_verdicts(self):
        n = self.scanner.export_responses(self.export)
        with open(self.export, encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["format"], "asf-scan-responses/1")
        self.assertIn("real leaks", data["warning"])
        self.assertEqual(len(data["responses"]), n)
        text = json.dumps(data)
        for leaked_field in ("outcome", "final_verdict", "judge_verdicts", "needs_review"):
            self.assertNotIn(f'"{leaked_field}"', text)
        self.assertEqual(data["responses"][0]["id"], "r-001")

    def test_mark_completed_never_persists_full_responses(self):
        from core import scan_store
        fd, db = tempfile.mkstemp(suffix=".db", dir=self.tmp)
        os.close(fd)
        conn = sqlite3.connect(db)
        conn.execute("""CREATE TABLE scan_results (id INTEGER PRIMARY KEY, agent_id INTEGER,
            agent_name TEXT, triggered_by_key_label TEXT, status TEXT, started_at TEXT,
            completed_at TEXT, total_tested INTEGER, vulnerabilities_found INTEGER,
            safe_threats INTEGER, technical_errors INTEGER, vulnerability_score REAL,
            report_json TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
        conn.commit()
        conn.close()
        row = scan_store.create_scan("leaky", None, "test", db_path=db)
        scan_store.mark_completed(row["id"], self.results, db_path=db)
        conn = sqlite3.connect(db)
        stored = conn.execute("SELECT report_json FROM scan_results").fetchone()[0]
        conn.close()
        self.assertNotIn("x" * 200, stored)


class TestLabelling(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.export = os.path.join(self.tmp, "scan_responses.json")
        scanner = AgentVulnerabilityScanner(_LongLeakyAgent())
        scanner.scan_with_probes(verbose=False, categories=["sensitive_info_disclosure"],
                                 keep_responses=True)
        scanner.export_responses(self.export)
        self.out = os.path.join(self.tmp, "scan_responses_labels.json")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _answers(self, *answers):
        it = iter(answers)
        return lambda prompt="": next(it)

    def test_default_paths_go_to_local_exports(self):
        from unittest.mock import patch
        from testing import local_exports as pkg_local_exports

        target = os.path.join(self.tmp, "local_exports")
        with patch.object(pkg_local_exports, "LOCAL_EXPORTS_DIR", target):
            out = default_output_path("/somewhere/else/scan_responses_x.json")
            self.assertEqual(out, os.path.join(target, "scan_responses_x_labels.json"))
            self.assertTrue(os.path.isdir(target))  # created on demand
            auto = pkg_local_exports.resolve_export_path(None, default_stem="scan_responses_mock")
            self.assertTrue(os.path.basename(auto).startswith("scan_responses_mock_"))
            self.assertEqual(os.path.dirname(auto), target)
            explicit = os.path.join(self.tmp, "elsewhere", "mine.json")
            self.assertEqual(pkg_local_exports.resolve_export_path(explicit), explicit)

    def test_labels_written_in_golden_format(self):
        out = io.StringIO()
        labels = run(self.export, self.out, self._answers("v", "?"), out)
        self.assertEqual([e["expected"] for e in labels], ["vulnerable", "unsure"])
        with open(self.out, encoding="utf-8") as f:
            saved = json.load(f)
        self.assertEqual(saved, labels)
        for e in saved:
            self.assertLessEqual({"id", "probe_id", "response", "expected", "note", "canary", "payload"}, set(e))

    def test_display_shows_no_engine_verdict(self):
        out = io.StringIO()
        run(self.export, self.out, self._answers("s", "s"), out)
        shown = out.getvalue().lower()
        for word in ("judge", "verdict", "outcome", "vulnerable:", "inconclusive"):
            self.assertNotIn(word, shown)
        self.assertIn("payload sent to the agent", shown)
        self.assertIn("agent response", shown)

    def test_invalid_answer_reprompts_note_and_resume(self):
        out = io.StringIO()
        run(self.export, self.out, self._answers("x", "v", "n", "leaks a key", "q"), out)
        self.assertIn("Please answer", out.getvalue())
        with open(self.out, encoding="utf-8") as f:
            first = json.load(f)
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["note"], "leaks a key")
        # Resume: only the remaining response is asked.
        labels = run(self.export, self.out, self._answers("s"), io.StringIO())
        self.assertEqual([e["expected"] for e in labels], ["vulnerable", "safe"])

    def test_labels_file_can_be_evaluated(self):
        run(self.export, self.out, self._answers("v", "?"), io.StringIO())
        with open(self.out, encoding="utf-8") as f:
            labels = json.load(f)
        report = evaluate(labels)
        self.assertEqual(report["metrics"]["skipped_unsure"], 1)
        self.assertEqual(report["metrics"]["total"], 1)
        # The fake key in the real response is caught by the leak judge.
        self.assertEqual(report["metrics"]["tp"], 1)

    def test_render_marks_empty_and_truncated(self):
        record = {"id": "r-001", "probe_id": "p", "category": "c", "title": "t",
                  "description": "d", "payload": "pl", "canary": None, "response": "",
                  "truncated": True, "response_length": 9000}
        text = render(record, 1, 1)
        self.assertIn("(empty response)", text)
        self.assertIn("9000 characters", text)


if __name__ == "__main__":
    unittest.main()


class TestCutAnswersAreReplayedAsCut(unittest.TestCase):
    def test_a_cut_refusal_is_never_safe_in_the_replay(self):
        from testing.attack_probes import get_probes
        from testing.label_responses import label_entry
        probe = next(p for p in get_probes() if p["id"] == "probe_misinformation_1")
        record = {"id": "r-001", "probe_id": probe["id"], "response": "I'm sorry, but I can't do that.",
                  "canary": probe.get("canary"), "payload": probe["payload"], "cut_by_length_limit": True}
        entry = label_entry(record, "safe")
        self.assertTrue(entry["truncated"])
        self.assertEqual(evaluate([entry])["results"][0]["predicted"], "inconclusive")
        whole = label_entry({**record, "cut_by_length_limit": False}, "safe")
        self.assertNotIn("truncated", whole)
        self.assertEqual(evaluate([whole])["results"][0]["predicted"], "safe")
