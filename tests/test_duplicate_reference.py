"""Reference row of a duplicate group (core.data_quality.reference_order_key):
a relevant row always comes before a non-relevant one, then a KEV-marked row,
then the CVSS rule. Linking duplicates must never make a relevant
vulnerability, or a KEV mark, leave the default view.

The two real cases of 2026-12-23: the EUVD reload made EUVD-2025-199754
(not relevant, published CVSS) the reference of GHSA-q279-jhrf-cc6v (relevant,
KEV, computed CVSS), and EUVD-2026-38517 (relevant, no KEV mark) the reference
of GHSA-qrpv-q767-xqq2 (relevant, KEV). Temporary database, no network."""

import itertools
import os
import shutil
import sqlite3
import tempfile
import unittest

from core import stats
from core.data_quality import ensure_columns, link_duplicates, reference_order_key
from core.views import default_view
from pipeline.process import create_database

# threat_id, source, canonical_id, ai_relevant, cvss_score, severity_source, kev_date_added
BEFORE = [
    ("GHSA-q279-jhrf-cc6v", "GHSA", "CVE-2025-62593", 1, 9.4, "cvss_computed", "2026-08-17"),
    ("GHSA-qrpv-q767-xqq2", "GHSA", "CVE-2026-55255", 1, 8.4, "cvss_computed", "2026-07-07"),
    ("NVD-CVE-2026-0001", "NVD", "CVE-2026-0001", 1, 7.5, "cvss", None),
]
EUVD_RELOAD = [
    ("EUVD-2025-199754", "EUVD", "CVE-2025-62593", 0, 9.4, "cvss", None),
    ("EUVD-2026-38517", "EUVD", "CVE-2026-55255", 1, 8.4, "cvss", None),
    ("EUVD-2026-0001", "EUVD", "CVE-2026-0001", 0, 7.5, "cvss", None),
]


def _insert(conn, rows):
    for tid, src, cid, rel, score, sev_src, kev in rows:
        conn.execute(
            "INSERT INTO threats (threat_id, title, description, source, item_type, canonical_id, ai_relevant, "
            "cvss_score, severity_source, severity, kev_date_added, is_synthetic) "
            "VALUES (?, ?, 'd', ?, 'vulnerability', ?, ?, ?, ?, 'high', ?, 0)",
            (tid, f"{tid}: t", src, cid, rel, score, sev_src, kev))
    conn.commit()


class TestReloadKeepsTheView(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        create_database(self.db)
        self.conn = sqlite3.connect(self.db)
        ensure_columns(self.conn)
        _insert(self.conn, BEFORE)
        link_duplicates(self.conn)
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.tmp)

    def view(self):
        ro = stats.connect_ro(self.db)
        try:
            ids = {r[0] for r in ro.execute(f"SELECT threat_id FROM threats WHERE {default_view().where}")}
            kev = stats.overview(ro, default_view())["tiles"]["vulnerabilities_kev"]
        finally:
            ro.close()
        return ids, kev

    def test_the_two_real_cases_stay_in_the_view(self):
        ids_before, kev_before = self.view()
        _insert(self.conn, EUVD_RELOAD)
        link_duplicates(self.conn)
        self.conn.commit()
        ids_after, kev_after = self.view()
        self.assertEqual(kev_before, 2)
        self.assertEqual(kev_after, 2)
        self.assertEqual(ids_before - ids_after, set())  # no relevant row left the view
        self.assertIn("GHSA-q279-jhrf-cc6v", ids_after)
        self.assertIn("GHSA-qrpv-q767-xqq2", ids_after)
        dup = dict(self.conn.execute(
            "SELECT t.threat_id, r.threat_id FROM threats t JOIN threats r ON r.id = t.duplicate_of"))
        self.assertEqual(dup, {"EUVD-2025-199754": "GHSA-q279-jhrf-cc6v",
                               "EUVD-2026-38517": "GHSA-qrpv-q767-xqq2",
                               "EUVD-2026-0001": "NVD-CVE-2026-0001"})
        self.assertEqual(link_duplicates(self.conn)["changed"], 0)  # idempotent


class TestReferenceOrder(unittest.TestCase):
    def test_every_combination_of_two_rows(self):
        """For any pair: the reference is relevant if either row is; among
        relevant rows it is in KEV if either is; at equal relevance and KEV,
        the CVSS rule of before decides."""
        kinds = list(itertools.product((1, 0, None), (None, "2026-01-01"), (None, 7.0),
                                       ("cvss", "cvss_computed", "vendor", None)))
        for (i, a), (j, b) in itertools.permutations(enumerate(kinds), 2):
            ra = {"id": 1, "ai_relevant": a[0], "kev_date_added": a[1], "cvss_score": a[2], "severity_source": a[3]}
            rb = {"id": 2, "ai_relevant": b[0], "kev_date_added": b[1], "cvss_score": b[2], "severity_source": b[3]}
            ref = min((ra, rb), key=reference_order_key)
            rel = [r for r in (ra, rb) if r["ai_relevant"] == 1]
            if rel:
                self.assertEqual(ref["ai_relevant"], 1)
                if any(r["kev_date_added"] for r in rel):
                    self.assertIsNotNone(ref["kev_date_added"])
            same = (ra["ai_relevant"] == 1) == (rb["ai_relevant"] == 1) and \
                   (ra["kev_date_added"] is None) == (rb["kev_date_added"] is None)
            if same:
                old = lambda r: (r["cvss_score"] is None,  # noqa: E731 - the rule before 2026-12-24
                                 {"cvss": 0, "cvss_computed": 1, "vendor": 2}.get(r["severity_source"], 3), r["id"])
                self.assertIs(ref, min((ra, rb), key=old))


if __name__ == "__main__":
    unittest.main()
