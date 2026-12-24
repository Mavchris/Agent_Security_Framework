"""Vague E step 2: updates of stored advisories (no network)."""

import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from core import advisory_updates as A
from core.data_quality import ensure_columns
from pipeline.process import create_database

NVD_FRESH = {
    "id": "CVE-2026-0001", "vulnStatus": "Analyzed", "lastModified": "2026-12-20T10:00:00.000",
    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
        "baseScore": 9.8, "baseSeverity": "CRITICAL",
        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
    "weaknesses": [{"description": [{"value": "CWE-78"}]}],
}


class _DB(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        create_database(self.db)
        self.conn = sqlite3.connect(self.db)
        ensure_columns(self.conn)
        # in NEW_COLUMNS since 2026-12-24: ensure_columns added them already
        self.assertEqual(A.ensure_advisory_columns(self.conn), [])
        self.conn.execute(
            "INSERT INTO threats (threat_id, title, description, source, item_type, severity, severity_source, "
            "cvss_score, cwe_ids, ai_relevant, is_synthetic, weakness_class, weakness_method, ai_category, ai_method) "
            "VALUES ('NVD-CVE-2026-0001', 't', 'OS command injection in an LLM agent tool', 'NVD', 'vulnerability', "
            "'unknown', 'unknown', NULL, NULL, 1, 0, 'other', 'rule', 'LLM06', 'rule')")
        self.conn.commit()

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.tmp)

    def row(self):
        self.conn.row_factory = sqlite3.Row
        r = dict(self.conn.execute("SELECT * FROM threats WHERE threat_id = 'NVD-CVE-2026-0001'").fetchone())
        self.conn.row_factory = None
        return r


class TestNvdUpdate(_DB):
    def test_score_and_cwe_published_later_are_taken_and_row_reclassified(self):
        row = self.row()
        diff = A.changes(row, A.fresh_from_nvd(NVD_FRESH))
        self.assertEqual(diff["cvss_score"], (None, 9.8))
        self.assertEqual(diff["severity"], ("unknown", "critical"))
        self.assertEqual(diff["cwe_ids"], (None, '["CWE-78"]'))
        self.assertEqual(diff["advisory_status"], (None, "published"))
        entry = A.apply(self.conn, row, diff)
        self.assertIn("reclassified", entry)
        after = self.row()
        self.assertEqual((after["cvss_score"], after["severity_source"]), (9.8, "cvss"))
        self.assertNotEqual(after["weakness_class"], "other")  # CWE-78 now drives the weakness class
        self.assertEqual(A.changes(after, A.fresh_from_nvd(NVD_FRESH)), {})  # second pass at zero

    def test_empty_never_erases_and_manual_never_touched(self):
        self.conn.execute("UPDATE threats SET cvss_score = 7.5, severity = 'high', severity_source = 'cvss', "
                          "weakness_method = 'manual', weakness_class = 'injection', asi_method = 'manual', "
                          "asi_category = 'ASI02'")
        row = self.row()
        diff = A.changes(row, A.fresh_from_nvd({**NVD_FRESH, "metrics": {}}))
        self.assertNotIn("cvss_score", diff)
        A.apply(self.conn, row, diff)
        after = self.row()
        self.assertEqual(after["cvss_score"], 7.5)
        self.assertEqual((after["weakness_class"], after["asi_category"]), ("injection", "ASI02"))

    def test_rejected_is_marked_not_deleted(self):
        row = self.row()
        A.apply(self.conn, row, A.changes(row, A.fresh_from_nvd({**NVD_FRESH, "vulnStatus": "Rejected"})))
        self.assertEqual(self.row()["advisory_status"], "rejected")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0], 1)


class TestOsvFresh(unittest.TestCase):
    def test_withdrawn_vector_and_cwe(self):
        f = A.fresh_from_osv({"id": "GHSA-1", "modified": "2026-12-01T00:00:00Z", "withdrawn": "2026-12-01",
                              "database_specific": {"cwe_ids": ["CWE-94"]},
                              "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]})
        self.assertEqual(f["advisory_status"], "withdrawn")
        self.assertEqual(f["cwe_ids"], '["CWE-94"]')
        self.assertEqual((f["cvss_score"], f["severity_source"]), (9.8, "cvss_computed"))


class TestFetchModified(unittest.TestCase):
    def test_pages_and_keeps_only_stored_cves(self):
        from scrapers.nvd_scraper import NVDScraper
        pages = [{"totalResults": 3, "resultsPerPage": 2,
                  "vulnerabilities": [{"cve": {"id": "CVE-1"}}, {"cve": {"id": "CVE-2"}}]},
                 {"totalResults": 3, "resultsPerPage": 2, "vulnerabilities": [{"cve": {"id": "CVE-3"}}]}]
        seen = []

        def get(url, params=None, headers=None, timeout=None):
            seen.append(params)
            r = MagicMock(status_code=200)
            r.json.return_value = pages[len(seen) - 1]
            return r

        s = NVDScraper(api_key="k", sleep=lambda x: None)
        with patch("scrapers.nvd_scraper.requests.get", side_effect=get):
            got = s.fetch_modified(datetime(2026, 12, 20, tzinfo=timezone.utc),
                                   datetime(2026, 12, 23, tzinfo=timezone.utc), wanted={"CVE-1", "CVE-3"})
        self.assertEqual([c["id"] for c in got], ["CVE-1", "CVE-3"])
        self.assertIn("lastModStartDate", seen[0])
        self.assertNotIn("keywordSearch", seen[0])
        self.assertEqual(seen[1]["startIndex"], 2)


if __name__ == "__main__":
    unittest.main()


class TestScript(_DB):
    def test_dry_run_writes_nothing_apply_then_zero(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "upd", os.path.join(os.path.dirname(__file__), "..", "scripts", "maintenance",
                                "update_advisories_2026_12.py"))
        U = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(U)
        cache = os.path.join(self.tmp, "cache")
        os.makedirs(cache)
        with open(os.path.join(cache, "nvd.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"id": "CVE-2026-0001", "record": NVD_FRESH}) + "\n")
        self.conn.commit()
        dry = U.run(self.db, cache_dir=cache, log_dir=os.path.join(self.tmp, "logs"))
        self.assertEqual((dry["rows_changed"], dry["second_pass_changes"]), (1, 0))
        self.assertIsNone(self.row()["cvss_score"])  # dry run: nothing written
        done = U.run(self.db, apply=True, cache_dir=cache, log_dir=os.path.join(self.tmp, "logs"))
        # the one row is the small trial (its changes in the log); the full pass then finds nothing left
        self.assertEqual(done["trial"]["rows"], ["NVD-CVE-2026-0001"])
        self.assertEqual((done["trial"]["rows_changed"], done["trial"]["second_pass_changes"]), (1, 0))
        self.assertIn("cvss_score", done["trial"]["log"][0]["changes"])
        self.assertEqual((done["rows_changed"], done["second_pass_changes"]), (0, 0))
        self.assertEqual(self.row()["cvss_score"], 9.8)
        self.assertTrue(os.path.exists(done["backup"]))


def _rejected(cve, reasons, replaced_by=None):
    cna = {"rejectedReasons": [{"lang": "en", "value": r} for r in reasons]}
    if replaced_by:
        cna["replacedBy"] = replaced_by
    return {"cveMetadata": {"cveId": cve, "state": "REJECTED"}, "containers": {"cna": cna}}


# The three real reasons that name another CVE, and the generic one (2026-12-24).
DUPLICATE = _rejected("CVE-2023-32785", [
    "DO NOT USE THIS CVE RECORD. ConsultIDs: CVE-2023-36189. Reason: This record is a duplicate of "
    "CVE-2023-36189. Notes: All CVE users should reference CVE-2023-36189 instead of this record."])
CANDIDATE = _rejected("CVE-2024-34511", [
    "DO NOT USE THIS CANDIDATE NUMBER. ConsultIDs: CVE-2024-1561. Reason: This candidate is a duplicate of "
    "CVE-2024-1561."])
REPLACED = _rejected("CVE-2025-34351", [
    "This CVE ID has been rejected or withdrawn by its CVE Numbering Authority. [...] Additionally, this "
    "assignment conflicts with an existing CVE (CVE-2023-48022)."], replaced_by=["CVE-2023-48022"])
GENERIC = _rejected("CVE-2024-7036", ["This CVE ID has been rejected or withdrawn by its CVE Numbering Authority."])


class TestRejectedAlias(unittest.TestCase):
    def test_designated_cve_from_the_reason_or_replaced_by(self):
        self.assertEqual(A.designated_cve(DUPLICATE), "CVE-2023-36189")
        self.assertEqual(A.designated_cve(CANDIDATE), "CVE-2024-1561")
        self.assertEqual(A.designated_cve(REPLACED), "CVE-2023-48022")
        self.assertIsNone(A.designated_cve(GENERIC))
        two = _rejected("CVE-2026-1", ["ConsultIDs: CVE-2026-2, see also duplicate of CVE-2026-3"])
        self.assertIsNone(A.designated_cve(two))  # two CVEs named: never guessed

    def test_alias_replaced_or_row_marked_never_guessed(self):
        row = {"threat_id": "GHSA-8h5w-f6q9-wg35", "title": "t", "canonical_id": "CVE-2023-32785",
               "cve_aliases": '["GHSA-8h5w-f6q9-wg35", "CVE-2023-32785"]', "record_flags": None}
        diff = A.rejected_alias_changes(row, {"CVE-2023-32785": DUPLICATE})
        self.assertEqual(json.loads(diff["cve_aliases"][1]), ["GHSA-8h5w-f6q9-wg35", "CVE-2023-36189"])
        self.assertEqual(diff["canonical_id"], ("CVE-2023-32785", "CVE-2023-36189"))
        self.assertNotIn("record_flags", diff)
        row2 = {**row, "threat_id": "GHSA-wcwp-9rcp-jvfg", "canonical_id": "CVE-2024-7036",
                "cve_aliases": '["GHSA-wcwp-9rcp-jvfg", "CVE-2024-7036"]', "record_flags": '["role_review"]'}
        diff2 = A.rejected_alias_changes(row2, {"CVE-2024-7036": GENERIC})
        self.assertEqual(set(diff2), {"record_flags"})  # the alias stays, the row is marked
        self.assertEqual(json.loads(diff2["record_flags"][1]), ["role_review", "cve_alias_rejected"])
        no_reason = {"cveMetadata": {"cveId": "CVE-2024-7036", "state": "REJECTED"}, "containers": {"cna": {}}}
        self.assertEqual(A.rejected_alias_changes(row2, {"CVE-2024-7036": no_reason}), {})  # reason unknown
        self.assertEqual(A.rejected_alias_changes(row2, {}), {})


class TestRejectedAliasScript(unittest.TestCase):
    """The update script on three GHSA rows: an alias replaced (the row joins the
    group of the designated CVE), an alias kept and marked, and the view."""

    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "upd2", os.path.join(os.path.dirname(__file__), "..", "scripts", "maintenance",
                                 "update_advisories_2026_12.py"))
        self.U = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.U)
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        create_database(self.db)
        c = sqlite3.connect(self.db)
        ensure_columns(c)
        for tid, src, cid, aliases, score in (
                ("NVD-CVE-2023-36189", "NVD", "CVE-2023-36189", None, 7.5),
                ("GHSA-8h5w-f6q9-wg35", "GHSA", "CVE-2023-32785", ["GHSA-8h5w-f6q9-wg35", "CVE-2023-32785"], 9.8),
                ("GHSA-wcwp-9rcp-jvfg", "GHSA", "CVE-2024-7036", ["GHSA-wcwp-9rcp-jvfg", "CVE-2024-7036"], 6.5)):
            c.execute("INSERT INTO threats (threat_id, title, description, source, item_type, canonical_id, "
                      "cve_aliases, ai_relevant, is_synthetic, severity, severity_source, cvss_score) "
                      "VALUES (?, 't', 'd', ?, 'vulnerability', ?, ?, 1, 0, 'high', 'cvss', ?)",
                      (tid, src, cid, json.dumps(aliases) if aliases else None, score))
        c.commit()
        c.close()
        self.cache = os.path.join(self.tmp, "cache")
        os.makedirs(self.cache)
        with open(os.path.join(self.cache, "cna.jsonl"), "w", encoding="utf-8") as f:
            for cve, rec in (("CVE-2023-32785", DUPLICATE), ("CVE-2024-7036", GENERIC)):
                f.write(json.dumps({"id": cve, "record": rec}) + "\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_apply_replaces_marks_relinks_and_keeps_the_advisories(self):
        from core.views import default_view
        logs = os.path.join(self.tmp, "logs")
        dry = self.U.run(self.db, cache_dir=self.cache, log_dir=logs)
        self.assertEqual(dry["rejected_aliases"], {"alias_replaced": 1, "marked_cve_alias_rejected": 1})
        self.assertEqual(dry["second_pass_changes"], 0)
        done = self.U.run(self.db, apply=True, cache_dir=self.cache, log_dir=logs, trial=0)
        self.assertEqual(done["second_pass_changes"], 0)
        self.assertEqual(done["duplicates_relinked"]["changed"], 1)
        c = sqlite3.connect(self.db)
        c.row_factory = sqlite3.Row
        rows = {r["threat_id"]: dict(r) for r in c.execute("SELECT * FROM threats")}
        view = {r[0] for r in c.execute(f"SELECT threat_id FROM threats WHERE {default_view().where}")}
        c.close()
        g = rows["GHSA-8h5w-f6q9-wg35"]
        self.assertEqual(g["canonical_id"], "CVE-2023-36189")
        self.assertIn("CVE-2023-36189", g["cve_aliases"])
        self.assertNotIn("CVE-2023-32785", g["cve_aliases"])
        # it joins the group of CVE-2023-36189, whose reference stays the NVD row (same relevance,
        # both scored by the source: the earliest inserted) - the vulnerability stays in the view
        self.assertEqual(g["duplicate_of"], rows["NVD-CVE-2023-36189"]["id"])
        w = rows["GHSA-wcwp-9rcp-jvfg"]
        self.assertEqual(json.loads(w["record_flags"]), ["cve_alias_rejected"])
        self.assertIn("CVE-2024-7036", w["cve_aliases"])
        self.assertEqual(view, {"NVD-CVE-2023-36189", "GHSA-wcwp-9rcp-jvfg"})  # no vulnerability lost

    def test_reason_fetched_when_the_cache_has_none(self):
        with open(os.path.join(self.cache, "cna.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"id": "CVE-2024-7036", "record": {
                "cveMetadata": {"cveId": "CVE-2024-7036", "state": "REJECTED"}, "containers": {"cna": {"affected": []}}
            }}) + "\n")
        calls = []

        def get(url, timeout=None):
            calls.append(url)
            r = MagicMock()
            r.json.return_value = {**GENERIC, "containers": {"cna": {**GENERIC["containers"]["cna"], "affected": []}}}
            return r

        self.assertEqual(self.U.refresh_rejection_reasons(self.cache, get, sleep=lambda s: None), {"fetched": 1})
        self.assertEqual(self.U.refresh_rejection_reasons(self.cache, get, sleep=lambda s: None), {})  # cached now
        self.assertEqual(len(calls), 1)
        self.assertIsNotNone(A.rejection_reasons(self.U.rejected_records(self.cache)["CVE-2024-7036"]))
