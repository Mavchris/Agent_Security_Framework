"""Vague D1 part 5, step 7: page Méthode et sources (core.method, core.stats.method, GET /v1/method).
Temporary database, no network."""

import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from core import method as M
from core import paths, stats
from core.collection_log import finish_run, start_run
from tests.test_views_stats import build_db

ROOT = Path(__file__).resolve().parent.parent
DATA_SOURCES = (ROOT / "DATA_SOURCES.md").read_text(encoding="utf-8")


class TestRegistry(unittest.TestCase):
    def test_statuses_and_fields(self):
        self.assertEqual(M.STATUSES, ("kept", "filtered", "disabled", "dropped"))
        ids = [s["id"] for s in M.SOURCES]
        self.assertEqual(len(ids), len(set(ids)))
        for s in M.SOURCES:
            self.assertIn(s["status"], M.STATUSES, s["id"])
            self.assertTrue(s["content"], s["id"])
            # an active source says how often it is collected; a source no longer used does not
            self.assertEqual(s["frequency"] is not None, s["status"] in ("kept", "filtered"), s["id"])
            self.assertTrue(s["licence_checked"] in (None, "recorded") or len(s["licence_checked"]) == 10, s["id"])
        by = M.sources_by_status()
        self.assertTrue(all(by[k] for k in M.STATUSES))

    def test_frequencies_come_from_the_planned_collection(self):
        from core.collection_schedule import NOT_PLANNED, PLANNED
        for s in M.SOURCES:
            if s["status"] not in ("kept", "filtered"):
                continue
            if s["pipeline"] in PLANNED:
                self.assertEqual(s["frequency"], M.FREQUENCY_TEXT[PLANNED[s["pipeline"]]], s["id"])
            else:
                self.assertIn(s["pipeline"], NOT_PLANNED, s["id"])
                self.assertEqual(s["frequency"], M.ON_DEMAND, s["id"])

    def test_licence_links(self):
        for s in M.SOURCES:
            self.assertIn("licence_url", s, s["id"])
            if s["licence_url"]:
                self.assertTrue(s["licence_url"].startswith("https://"), s["id"])
                self.assertTrue(s["licence_checked"], s["id"])
        by = {s["id"]: s for s in M.SOURCES}
        # checked on the official pages, 2026-12-23
        self.assertEqual(by["arxiv"]["licence_checked"], "2026-12-23")
        self.assertIn("CC0 1.0", by["arxiv"]["licence"])
        self.assertEqual(by["attack"]["licence_checked"], "2026-12-23")
        # their official pages state no reuse terms for the data (or could not be read): badge kept
        for sid in ("nvd", "euvd", "cve", "circl", "github"):
            self.assertIsNone(by[sid]["licence_checked"], sid)
        self.assertIn("info.arxiv.org/help/api/tou.html", DATA_SOURCES)
        self.assertIn("attack.mitre.org/resources/legal-and-branding/terms-of-use", DATA_SOURCES)

    def test_checked_licences_are_those_data_sources_records(self):
        for s in M.SOURCES:
            if s["licence_checked"]:
                for part in ("CC BY 4.0", "CC0 1.0", "Apache-2.0", "MIT"):
                    if part in (s["licence"] or ""):
                        self.assertIn(part.replace("CC BY 4.0", "CC-BY-4.0").split()[0], DATA_SOURCES, s["id"])

    def test_measure_matches_data_sources_and_its_interval(self):
        m = M.MEASURE
        self.assertIn(f"**{m['test']['right']}/{m['test']['rows']} on both axes**", DATA_SOURCES)
        self.assertIn(f"dev {m['dev']['right']}/{m['dev']['rows']} rows right on both axes", DATA_SOURCES)
        self.assertIn(f"weakness {m['test_weakness']['right']}/40, AI {m['test_ai']['right']}/40", DATA_SOURCES)
        lo, hi = M.wilson(32, 40)
        self.assertEqual((round(lo * 100), round(hi * 100)), (65, 90))   # "roughly 65 to 90 %" in DATA_SOURCES
        self.assertIn("roughly 65 to 90 %", DATA_SOURCES)

    def test_every_change_points_at_its_entry_in_data_sources(self):
        section = DATA_SOURCES.split("**Changed after the test measurement**", 1)[1].split("**Known limits**", 1)[0]
        for c in M.CHANGES:
            self.assertIn(c["ref"], section, c)
            self.assertIn(c["axis"], ("label", "weakness", "ai", "asi", "weakness+ai"))
        dates = [c["date"] for c in M.CHANGES]
        self.assertEqual(dates, sorted(dates))


class TestMethodFigures(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        build_db(self.db)
        self.conn = stats.connect_ro(self.db)
        stats._DRIFT_CACHE.clear()

    def tearDown(self):
        self.conn.close()
        stats._DRIFT_CACHE.clear()
        shutil.rmtree(self.tmp)

    def test_every_source_of_the_database_is_listed_and_counted(self):
        m = stats.method(self.conn, self.db)
        self.assertEqual(m["unlisted_sources"], [])
        total = self.conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
        self.assertEqual(sum(s["rows"] for s in m["sources"]), total)
        in_view = self.conn.execute(f"SELECT COUNT(*) FROM threats WHERE {stats.default_view().where}").fetchone()[0]
        self.assertEqual(sum(s["in_view"] for s in m["sources"]), in_view)
        by = {s["id"]: s for s in m["sources"]}
        self.assertEqual((by["attack"]["rows"], by["attack"]["in_view"]), (1, 0))     # disabled: kept, out of view
        self.assertEqual((by["censys"]["rows"], by["censys"]["synthetic"]), (1, 1))
        self.assertEqual(by["kev"]["kev"], {"marked": 1, "marked_in_view": 1})
        self.assertIsNone(by["nvd"]["last_collection"])                              # no run in the journal yet

    def test_last_collection_comes_from_the_journal(self):
        run = start_run(self.db)
        finish_run(self.db, run, "partial", source_counts={"NVD": 3, "OSV": 0}, failed_sources=["EUVD"])
        conn = stats.connect_ro(self.db)
        try:
            by = {s["id"]: s for s in stats.method(conn, self.db)["sources"]}
        finally:
            conn.close()
        self.assertEqual((by["nvd"]["last_collection"]["count"], by["nvd"]["last_collection"]["failed"]), (3, False))
        self.assertTrue(by["euvd"]["last_collection"]["failed"])
        self.assertEqual(by["nvd"]["last_collection"]["status"], "partial")
        self.assertIsNone(by["attack"]["last_collection"])

    def test_rule_drift_is_cached_until_the_database_changes(self):
        first = stats.rule_drift_cached(self.conn, self.db)
        self.assertIs(stats.rule_drift_cached(self.conn, self.db), first)
        rw = sqlite3.connect(self.db)
        rw.execute("UPDATE threats SET weakness_class = 'xss' WHERE threat_id = 'NVD-CVE-2026-0001'")
        rw.commit()
        rw.close()
        later = os.path.getmtime(self.db) + 5
        os.utime(self.db, (later, later))
        again = stats.rule_drift_cached(self.conn, self.db)
        self.assertIsNot(again, first)
        # recomputed: it now reads the new stored value
        stored = {e["threat_id"]: e["stored"][0] for e in again["weakness"]["examples"]}
        self.assertEqual(stored.get("NVD-CVE-2026-0001"), "xss")
        self.assertIn("computed_at", again)

    def test_api_gives_the_same_figures(self):
        from api.app import app
        with patch.object(paths, "THREATS_DB", self.db):
            got = TestClient(app).get("/v1/method")
        self.assertEqual(got.status_code, 200, got.text)
        body = got.json()
        want = stats.method(self.conn, self.db)
        self.assertEqual([(s["id"], s["rows"], s["in_view"]) for s in body["sources"]],
                         [(s["id"], s["rows"], s["in_view"]) for s in want["sources"]])
        self.assertEqual(body["measure"]["interval_95"], [0.652, 0.895])
        self.assertEqual(body["rule_drift"]["weakness"]["checked"], want["rule_drift"]["weakness"]["checked"])


from tests.test_range_sources import Net, RangeCase, euvd_threat, nvd_threat  # noqa: E402

class TestMethodPageCount(RangeCase):
    """Page Méthode: the vulnerabilities of the view with no known version range (nor in their group)."""

    def test_count_by_group_with_pending(self):
        from types import SimpleNamespace
        from core.stats import version_ranges
        self.collect({"NVDScraper": [nvd_threat()]}, ["NVD"], Net())           # ranges
        self.collect({"EUVDScraper": [euvd_threat()]}, ["EUVD"], Net(fail=True))  # pending
        c = sqlite3.connect(self.db)
        c.execute("INSERT INTO threats (threat_id, title, source, canonical_id, item_type, is_synthetic) "
                  "VALUES ('EUVD-2026-99991', 't', 'EUVD', 'CVE-2026-99991', 'vulnerability', 0)")  # same group
        c.commit()
        try:
            got = version_ranges(c, SimpleNamespace(where="COALESCE(is_synthetic, 0) = 0"))
            self.assertEqual(got, {"vulnerabilities": 3, "without_range": 1, "pending": 1})
        finally:
            c.close()


if __name__ == "__main__":
    unittest.main()
