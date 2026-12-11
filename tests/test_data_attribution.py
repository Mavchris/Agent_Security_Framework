"""CC BY 4.0 attribution (GHSA / PyPA / Go advisory data) must be shown in the
footer of every dashboard page that displays threat rows."""

import unittest

from streamlit.testing.v1 import AppTest

PAGES = ("dashboard/main.py", "dashboard/pages/catalog.py", "dashboard/pages/intelligence.py")


class TestDataAttribution(unittest.TestCase):

    def test_attribution_in_footer(self):
        for page in PAGES:
            with self.subTest(page=page):
                at = AppTest.from_file(page, default_timeout=60).run()
                self.assertFalse(at.exception)
                text = " ".join(m.value for m in at.markdown)
                self.assertIn("GitHub Advisory Database", text)
                self.assertIn("creativecommons.org/licenses/by/4.0", text)
                self.assertIn("modified", text)


if __name__ == "__main__":
    unittest.main()
