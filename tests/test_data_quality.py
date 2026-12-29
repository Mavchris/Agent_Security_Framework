"""
Tests for Vague D1 part 2: core/data_quality.py, the data-quality
migration script, and the pipeline storing the new fields (the rewritten
NVD scraper is tested in tests/test_nvd_scraper.py).
"""

import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.data_quality import (
    arxiv_published_month, canonical_id, ensure_columns, link_duplicates,
    coherent_severity, normalize_severity, parse_aliases, parse_cvss_score, published_day, severity_from_cvss,
    published_with_precision, SEVERITY_SOURCES,
)

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "migrate_dq", ROOT / "scripts" / "maintenance" / "migrate_data_quality_2026_12.py")
migrate_dq = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(migrate_dq)


class TestPublishedPrecision(unittest.TestCase):

    def test_source_granularity_is_kept(self):
        self.assertEqual(published_with_precision("2020-01-01", "year"), ("2020-01-01", "year"))
        self.assertEqual(published_with_precision("2022-07-01", "month"), ("2022-07-01", "month"))
        self.assertEqual(published_with_precision("2023-10-25"), ("2023-10-25", "day"))
        self.assertEqual(published_with_precision("2023-10-25", "decade"), ("2023-10-25", "day"))
        self.assertEqual(published_with_precision("", "year"), (None, None))

    def test_not_applicable_is_a_known_severity_source(self):
        self.assertIn("not_applicable", SEVERITY_SOURCES)


class TestSeverity(unittest.TestCase):

    def test_cvss_thresholds_at_boundaries(self):
        cases = {
            10.0: "critical", 9.0: "critical", 8.9: "high", 7.0: "high", 6.9: "medium",
            4.0: "medium", 3.9: "low", 0.1: "low", 0.0: "none", "0": "none",
            10.1: "unknown", None: "unknown", "7.5": "high", "n/a": "unknown",
        }
        for score, expected in cases.items():
            with self.subTest(score=score):
                self.assertEqual(severity_from_cvss(score), expected)

    def test_normalize_severity(self):
        self.assertEqual(normalize_severity("HIGH"), "high")
        self.assertEqual(normalize_severity("Moderate"), "medium")
        self.assertEqual(normalize_severity("important"), "high")
        self.assertEqual(normalize_severity(None), "unknown")
        self.assertEqual(normalize_severity("bogus"), "unknown")
        self.assertEqual(normalize_severity("NONE"), "none")

    def test_coherent_severity(self):
        # NVD publishes 0.0 / "NONE" (e.g. CVE-2026-55611, C:N/I:N/A:N): kept as is
        self.assertEqual(coherent_severity("none", "cvss", 0.0), ("none", "cvss"))
        # "none" without the 0.0 score that defines it is not a severity
        self.assertEqual(coherent_severity("none", "vendor", None), ("unknown", "vendor"))
        self.assertEqual(coherent_severity("none", "cvss", 5.0), ("unknown", "cvss"))
        # a CVSS source with neither score nor severity says nothing
        self.assertEqual(coherent_severity("unknown", "cvss", None), ("unknown", "unknown"))
        self.assertEqual(coherent_severity("high", "cvss", None), ("high", "cvss"))
        self.assertEqual(coherent_severity("high", "vendor", None), ("high", "vendor"))

    def test_parse_cvss_score(self):
        self.assertEqual(parse_cvss_score("8.1"), 8.1)
        self.assertIsNone(parse_cvss_score(11))
        self.assertIsNone(parse_cvss_score(None))
        for bad in ("unknown", "N/A", "", "nan", "inf", "-0.1", True, False, [], "7,5"):
            self.assertIsNone(parse_cvss_score(bad), bad)
        self.assertEqual(parse_cvss_score(0), 0.0)


class TestDates(unittest.TestCase):

    def test_published_day(self):
        self.assertEqual(published_day("2026-08-19T21:58:51.000"), ("2026-08-19", "day"))
        self.assertEqual(published_day("2026-01-15"), ("2026-01-15", "day"))
        for bad in ("", None, "15.01.2026", "2026-13-01", "1890-01-01"):
            self.assertEqual(published_day(bad), (None, None))

    def test_arxiv_month_from_id(self):
        self.assertEqual(arxiv_published_month("ARX-2412.02323v2"), ("2024-12-01", "month"))
        self.assertEqual(arxiv_published_month("ARX-0704.0001"), ("2007-04-01", "month"))
        for bad in ("ARX-2024-001", "ARX-2413.00001", "ARX-0703.0001", "GH-1", None):
            with self.subTest(threat_id=bad):
                self.assertEqual(arxiv_published_month(bad), (None, None))


class TestCanonicalId(unittest.TestCase):

    def test_parse_aliases(self):
        self.assertEqual(parse_aliases('["cve-2026-1111", "GHSA-JFH8-C2JP-5V3Q"]'),
                         ["CVE-2026-1111", "GHSA-jfh8-c2jp-5v3q"])
        self.assertEqual(parse_aliases("CVE-2026-1111\nCVE-2026-1111"), ["CVE-2026-1111"])
        self.assertEqual(parse_aliases(None), [])

    def test_rules(self):
        self.assertEqual(canonical_id("NVD-CVE-2026-1111"), "CVE-2026-1111")
        self.assertEqual(canonical_id("CVE-2026-2222"), "CVE-2026-2222")
        self.assertEqual(canonical_id("JVNDB-2026-1", title="CVE-2026-3333: bug"), "CVE-2026-3333")
        self.assertEqual(canonical_id("EUVD-2026-1", ["CVE-2026-4444", "GHSA-jfh8-c2jp-5v3q"]), "CVE-2026-4444")
        self.assertIsNone(canonical_id("EUVD-2026-2", ["CVE-2026-1", "CVE-2026-2"]))  # ambiguous
        self.assertEqual(canonical_id("EUVD-2026-3", ["GHSA-jfh8-c2jp-5v3q"]), "GHSA-jfh8-c2jp-5v3q")
        self.assertIsNone(canonical_id("BDU-2026-1", title="Уязвимость CVE-2026-5555"))  # not a prefix
        self.assertIsNone(canonical_id("GH-123", title="repo"))


def _make_db(path, rows):
    conn = sqlite3.connect(path)
    conn.execute("""CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT UNIQUE, title TEXT,
        description TEXT, threat_type TEXT, severity TEXT, source TEXT, url TEXT,
        collected_at TIMESTAMP, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, ai_relevant BOOLEAN)""")
    conn.executemany(
        "INSERT INTO threats (threat_id, title, description, threat_type, severity, source, collected_at,"
        " ai_relevant) VALUES (?, ?, 'd', 'other', ?, ?, ?, 0)", rows)
    conn.commit()
    conn.close()


class TestLinkDuplicates(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "t.db")
        _make_db(self.db, [
            ("NVD-CVE-2026-1", "CVE-2026-1", "high", "NVD", "2026-12-10"),
            ("EUVD-2026-9", "EUVD-2026-9: x", "high", "EUVD", "2026-12-10"),
            ("JVNDB-1", "CVE-2026-1: y", "medium", "JVN", "2026-12-10"),
            ("CENSYS-1", "fake", "high", "Censys", "2026-12-10"),
        ])
        self.conn = sqlite3.connect(self.db)
        ensure_columns(self.conn)
        self.conn.execute("UPDATE threats SET canonical_id='CVE-2026-1' WHERE id IN (1, 2, 3, 4)")
        self.conn.execute("UPDATE threats SET severity_source='cvss', cvss_score=8.0 WHERE id=2")
        self.conn.execute("UPDATE threats SET severity_source='cvss' WHERE id IN (1, 3)")
        self.conn.execute("UPDATE threats SET is_synthetic=1 WHERE id=4")
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_reference_rule_no_deletion_idempotent_synthetic_excluded(self):
        stats = link_duplicates(self.conn)
        rows = dict(self.conn.execute("SELECT id, duplicate_of FROM threats").fetchall())
        self.assertEqual(rows, {1: 2, 2: None, 3: 2, 4: None})  # scored row 2 is the reference
        self.assertEqual(stats["groups"], 1)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0], 4)
        self.assertEqual(link_duplicates(self.conn)["changed"], 0)


SEED_ROW = ("CVE-2024-1001", "Prompt injection vulnerability in Claude API", "high", "CVE",
            "2026-03-23T22:00:13.310715")


class TestMigration(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        _make_db(self.db, [
            SEED_ROW,
            ("CVE-2024-1002", "A real CVE that happens to share the numbering", "high", "CVE",
             "2026-08-24T10:00:00"),
            ("ARX-2412.02323v2", "paper", "medium", "ArXiv", "2026-08-24"),
            ("EUVD-2026-1", "EUVD-2026-1: bug", "high", "EUVD", "2026-12-10"),
            ("BDU-2026-1", "t", "unknown", "FSTEC", "2026-12-10"),
            ("BDU-2026-2", "t", "high", "FSTEC", "2026-12-10"),
            ("GH-1", "repo", "low", "GitHub", "2026-12-10"),
            ("CENSYS-1", "fake", "high", "Censys", "2026-03-23"),
            ("NVD-CVE-1999-0001", "CVE-1999-0001", "unknown", "NVD", "2026-03-23"),
        ])
        self.data_dir = os.path.join(self.tmp, "data")
        os.makedirs(self.data_dir)
        with open(os.path.join(self.data_dir, "raw_euvd.json"), "w", encoding="utf-8") as f:
            json.dump([
                {"threat_id": "EUVD-2026-1", "source": "EUVD", "published": "2026-11-02",
                 "cve_aliases": ["CVE-2026-7777"]},
                {"threat_id": "EUVD-2026-1", "source": "NVD", "published": "1999-01-01"},  # wrong source
            ], f)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _digest(self):
        with open(self.db, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def _rows(self):
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        rows = {r["threat_id"]: dict(r) for r in conn.execute("SELECT * FROM threats")}
        conn.close()
        return rows

    def test_dry_run_does_not_touch_the_database(self):
        before = self._digest()
        rep = migrate_dq.migrate(self.db, self.data_dir, apply=False)
        self.assertEqual(self._digest(), before)
        self.assertEqual(rep["mode"], "dry-run")
        self.assertGreater(rep["rows_touched"], 0)
        self.assertEqual([r["threat_id"] for r in rep["seed_rows_marked"]], ["CVE-2024-1001"])

    def test_apply_backup_log_and_rules(self):
        rep = migrate_dq.migrate(self.db, self.data_dir, apply=True, log_dir=os.path.join(self.tmp, "logs"))
        self.assertTrue(os.path.exists(rep["backup"]))
        self.assertTrue(os.path.exists(rep["log"]))
        rows = self._rows()
        self.assertEqual(len(rows), 9)  # nothing deleted
        # seed row: exact match only; the real CVE with a neighbouring number is untouched
        self.assertEqual(rows["CVE-2024-1001"]["is_synthetic"], 1)
        self.assertIsNone(rows["CVE-2024-1001"]["canonical_id"])
        self.assertEqual(rows["CVE-2024-1001"]["severity_source"], "manual")
        self.assertEqual(rows["CVE-2024-1002"]["is_synthetic"], 0)
        self.assertEqual(rows["CVE-2024-1002"]["canonical_id"], "CVE-2024-1002")
        self.assertEqual(rows["CENSYS-1"]["is_synthetic"], 1)
        # severity_source
        self.assertEqual(rows["BDU-2026-1"]["severity_source"], "unknown")
        self.assertEqual(rows["BDU-2026-2"]["severity_source"], "vendor")
        self.assertEqual(rows["GH-1"]["severity_source"], "not_applicable")
        self.assertEqual(rows["NVD-CVE-1999-0001"]["severity_source"], "unknown")
        self.assertEqual(rows["NVD-CVE-1999-0001"]["ai_relevant"], 0)  # left as is
        # raw dump: certain match only (same id AND source)
        self.assertEqual(rows["EUVD-2026-1"]["published_at"], "2026-11-02")
        self.assertEqual(rows["EUVD-2026-1"]["published_precision"], "day")
        self.assertEqual(json.loads(rows["EUVD-2026-1"]["cve_aliases"]), ["CVE-2026-7777"])
        self.assertEqual(rows["EUVD-2026-1"]["canonical_id"], "CVE-2026-7777")
        # arXiv month, flagged as month precision
        self.assertEqual(rows["ARX-2412.02323v2"]["published_at"], "2024-12-01")
        self.assertEqual(rows["ARX-2412.02323v2"]["published_precision"], "month")
        self.assertIsNone(rows["GH-1"]["published_at"])

    def test_idempotent(self):
        migrate_dq.migrate(self.db, self.data_dir, apply=True, log_dir=os.path.join(self.tmp, "logs"))
        first = self._rows()
        rep = migrate_dq.migrate(self.db, self.data_dir, apply=True, log_dir=os.path.join(self.tmp, "logs"))
        self.assertEqual(rep["changed_values"], 0)
        self.assertEqual(self._rows(), first)


class TestPipelineStoresNewFields(unittest.TestCase):

    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        real_connect = sqlite3.connect
        self.patcher = patch("pipeline.process.sqlite3.connect", side_effect=lambda *a, **k: real_connect(self.db))
        self.patcher.start()
        self._real_connect = real_connect

    def tearDown(self):
        self.patcher.stop()
        os.remove(self.db)

    def _run(self, enrich_get=None, extra=None):
        from tests.test_pipeline import _make_threat, _mocked_scrapers
        from pipeline.process import run_pipeline
        from tests.test_enrichment import NVD, fake_get
        if enrich_get is None:  # the CWE lookup of the EUVD row (NVD, by CVE id)
            enrich_get = fake_get
        threats = {
            "EUVDScraper": [_make_threat("EUVD", 1, threat_id="EUVD-2026-1", severity="high",
                                         severity_source="cvss", cvss_score=8.1, published="2026-11-02",
                                         cve_aliases=["CVE-2026-9999"])],
            "NVDScraper": [_make_threat("NVD", 1, threat_id="NVD-CVE-2026-9999", severity="critical",
                                        severity_source="cvss", published="2026-11-03", cwe_ids=["CWE-79"])],
            "ArxivScraper": [_make_threat("ArXiv", 1, threat_id="ARX-2501.00001v1", severity="medium",
                                          severity_source="default")],
        }
        threats.update(extra or {})
        with _mocked_scrapers(threats) as mocks, \
                patch.dict(NVD, {"CVE-2026-9999": {"cwes": ["CWE-79"], "cpes": []}}):
            self.result = run_pipeline(enrich_get=enrich_get)
        return mocks

    def _rows(self):
        conn = self._real_connect(self.db)
        conn.row_factory = sqlite3.Row
        rows = {r["threat_id"]: dict(r) for r in conn.execute("SELECT * FROM threats")}
        conn.close()
        return rows

    def test_fields_stored_and_duplicates_linked(self):
        mocks = self._run()
        rows = self._rows()
        euvd, nvd = rows["EUVD-2026-1"], rows["NVD-CVE-2026-9999"]
        self.assertEqual(euvd["cvss_score"], 8.1)
        self.assertEqual(euvd["severity_source"], "cvss")
        self.assertEqual((euvd["published_at"], euvd["published_precision"]), ("2026-11-02", "day"))
        self.assertEqual(euvd["canonical_id"], "CVE-2026-9999")
        self.assertEqual(nvd["canonical_id"], "CVE-2026-9999")
        self.assertIsNone(euvd["duplicate_of"])           # has a CVSS score -> reference
        self.assertEqual(nvd["duplicate_of"], euvd["id"])  # linked, not deleted
        arx = rows["ARX-2501.00001v1"]
        self.assertEqual((arx["published_at"], arx["published_precision"]), ("2025-01-01", "month"))

    def test_synthetic_record_stored_flagged_without_canonical_id(self):
        # No source produces synthetic records since v2 (Censys, OpenCTI removed);
        # the storage rule still holds for a record that says it is one.
        from tests.test_pipeline import _make_threat
        self._run(extra={"GitHubScraper": [_make_threat("GitHub", 1, threat_id="GH-SYN-1", severity="high",
                                                        severity_source="manual", is_synthetic=True)]})
        row = self._rows()["GH-SYN-1"]
        self.assertEqual(row["is_synthetic"], 1)
        self.assertIsNone(row["canonical_id"])


if __name__ == "__main__":
    unittest.main()


class TestPipelineOnly(unittest.TestCase):

    def test_unknown_source_rejected(self):
        from pipeline.process import run_pipeline
        with self.assertRaises(ValueError):
            run_pipeline(only=["Nope"])

    def test_only_runs_selected_sources(self):
        fd, db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        real_connect = sqlite3.connect
        try:
            with patch("pipeline.process.sqlite3.connect", side_effect=lambda *a, **k: real_connect(db)):
                from tests.test_pipeline import _make_threat, _mocked_scrapers
                from pipeline.process import run_pipeline
                with _mocked_scrapers({"NVDScraper": [_make_threat("NVD", 1)],
                                       "GitHubScraper": [_make_threat("GitHub", 1)]}) as mocks:
                    run_pipeline(only=["NVD"], nvd_since="SINCE")
                mocks["GitHubScraper"].assert_not_called()
                mocks["NVDScraper"].return_value.fetch_cves.assert_called_once_with(max_results=2000, since="SINCE")
            conn = real_connect(db)
            self.assertEqual([r[0] for r in conn.execute("SELECT source FROM threats")], ["NVD"])
            conn.close()
        finally:
            os.remove(db)


class TestRefreshTruncatedDescriptions(unittest.TestCase):

    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "refresh_desc", ROOT / "scripts" / "maintenance" / "refresh_truncated_descriptions_2026_12.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT, source TEXT, title TEXT,"
                     " description TEXT, detection_keywords TEXT, ai_relevant BOOLEAN)")
        cut = "In the Linux kernel, a race was fixed. " + "x" * 961
        assert len(cut) == 1000
        conn.executemany("INSERT INTO threats (threat_id, source, title, description, detection_keywords, ai_relevant)"
                         " VALUES (?,?,?,?,?,0)", [
            ("NVD-CVE-2026-10001", "NVD", "CVE-2026-10001", cut, json.dumps(["CVE-2026-10001", "LLM"])),     # keyword cut off
            ("NVD-CVE-2026-10002", "NVD", "CVE-2026-10002", "LLM " + "y" * 996, json.dumps(["CVE-2026-10002", "LLM"])),  # keyword present
            ("NVD-CVE-2026-10003", "NVD", "CVE-2026-10003", "short", json.dumps(["CVE-2026-10003", "LLM"])),
        ])
        conn.commit()
        conn.close()

        class FakeScraper:
            request_count = 0

            def fetch_cve_description(self, cve_id):
                self.request_count += 1
                return ("In the Linux kernel, a race was fixed. " + "x" * 961
                        + " Found by code review with LLM assistance.")

        self.scraper = FakeScraper()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_selection_dry_run_apply_idempotent(self):
        digest = hashlib.sha256(open(self.db, "rb").read()).hexdigest()
        rep = self.mod.refresh(self.db, apply=False, scraper=self.scraper)
        self.assertEqual(hashlib.sha256(open(self.db, "rb").read()).hexdigest(), digest)
        self.assertEqual(rep["selected"], 1)  # only the row whose keyword was cut off
        self.assertEqual(rep["refreshed"], 1)
        self.assertFalse(rep["results"][0]["relevant_after"])  # full text: AI only as a dev tool
        self.assertEqual(self.mod.refresh(self.db, apply=False, all_truncated=True, scraper=self.scraper)["selected"], 2)
        rep = self.mod.refresh(self.db, apply=True, scraper=self.scraper, log_dir=os.path.join(self.tmp, "logs"))
        self.assertTrue(os.path.exists(rep["backup"]) and os.path.exists(rep["log"]))
        conn = sqlite3.connect(self.db)
        lengths = dict(conn.execute("SELECT threat_id, length(description) FROM threats").fetchall())
        conn.close()
        self.assertGreater(lengths["NVD-CVE-2026-10001"], 1000)
        self.assertEqual(len(lengths), 3)  # nothing deleted
        self.assertEqual(self.mod.refresh(self.db, apply=False, scraper=self.scraper)["selected"], 0)
