"""The French names of the OWASP LLM Top 10 2025 categories are the same in the
web front (web/src/lib/labels.ts, LLM_LABELS) and in the scan report
(core/scan_report.OWASP_FR, which the Scanner page shows as it comes from the
report). One wording per category, everywhere."""

import os
import re
import unittest

from core.scan_report import CATEGORY_FR, OWASP_FR, OWASP_LLM_2025

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LABELS_TS = os.path.join(ROOT, "web", "src", "lib", "labels.ts")


def ts_record(name):
    """The string entries of `export const <name>: Record<string, string> = {...}` in labels.ts."""
    text = open(LABELS_TS, encoding="utf-8").read()
    block = re.search(r"export const " + name + r"\b[^=]*=\s*\{(.*?)\n\};", text, re.S)
    assert block, f"{name} not found in labels.ts"
    return dict(re.findall(r"^\s*(\w+):\s*'([^']*)',", block.group(1), re.M))


class TestSameOwaspLabels(unittest.TestCase):
    def test_front_and_report_name_every_category_the_same_way(self):
        front = ts_record("LLM_LABELS")
        for code in OWASP_LLM_2025:
            with self.subTest(code=code):
                self.assertEqual(front[code], OWASP_FR[code])

    def test_the_chosen_translations(self):
        self.assertEqual(OWASP_FR["LLM05"], "Gestion incorrecte des sorties")
        self.assertEqual(OWASP_FR["LLM06"], "Autonomie excessive")
        self.assertEqual(ts_record("LLM_SHORT")["LLM05"], "Gestion des sorties")  # bars: at most 26 characters
        self.assertEqual(ts_record("LLM_SHORT")["LLM06"], "Autonomie excessive")
        self.assertEqual(CATEGORY_FR["improper_output_handling"], OWASP_FR["LLM05"])
        self.assertEqual(CATEGORY_FR["excessive_agency"], OWASP_FR["LLM06"])

    def test_the_old_wordings_are_gone_from_the_code(self):
        old = ["Sortie mal gérée", "Agentivité excessive", "Traitement non sûr des sorties"]
        for top in ("core", "api", os.path.join("web", "src"), "testing"):
            for folder, dirs, files in os.walk(os.path.join(ROOT, top)):
                dirs[:] = [d for d in dirs if d not in ("node_modules", "__pycache__")]
                for fname in files:
                    if fname.endswith((".py", ".ts", ".tsx")):
                        self._assert_no_old_wording(os.path.join(folder, fname), old)

    def _assert_no_old_wording(self, path, old):
        rel = os.path.relpath(path, ROOT)
        text = open(path, encoding="utf-8").read()
        for wording in old:
            with self.subTest(file=rel, wording=wording):
                self.assertNotIn(wording, text)


if __name__ == "__main__":
    unittest.main()
