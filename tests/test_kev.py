"""Tests for scrapers/kev_scraper.py and core/kev.py - no network, temp DB."""

import json
import sqlite3
import unittest

from core.data_quality import NEW_COLUMNS
from core.kev import enrich_kev, row_cve_ids
from scrapers.kev_scraper import KEVScraper

RECORDED = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.12.10",
    "vulnerabilities": [
        {"cveID": "CVE-2026-42208", "vendorProject": "X", "product": "Y", "vulnerabilityName": "n",
         "dateAdded": "2026-11-20", "knownRansomwareCampaignUse": "Unknown"},
        {"cveID": "cve-2024-0001", "dateAdded": "2024-02-02", "knownRansomwareCampaignUse": "Known"},
        {"cveID": "not-a-cve", "dateAdded": "2024-01-01"},
    ],
}


def _db(rows):
    conn = sqlite3.connect(":memory:")
    cols = ", ".join(f"{n} {t}" for n, t in NEW_COLUMNS)
    conn.execute(f"CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT, title TEXT, {cols})")
    for r in rows:
        conn.execute("INSERT INTO threats (threat_id, title, canonical_id, cve_aliases, is_synthetic, "
                     "kev_date_added) VALUES (?,?,?,?,?,?)",
                     (r["threat_id"], r.get("title", ""), r.get("canonical_id"),
                      json.dumps(r["aliases"]) if r.get("aliases") else None,
                      r.get("is_synthetic", 0), r.get("kev_date_added")))
    return conn


class TestKEV(unittest.TestCase):

    def setUp(self):
        self.entries = KEVScraper().parse(RECORDED)

    def test_parse(self):
        self.assertEqual([e["cve_id"] for e in self.entries], ["CVE-2026-42208", "CVE-2024-0001"])
        self.assertEqual(self.entries[1]["ransomware_use"], "Known")

    def test_row_ids_from_threat_id_canonical_and_aliases_only(self):
        self.assertEqual(row_cve_ids("NVD-CVE-2026-42208", "CVE-2026-42208", None), ["CVE-2026-42208"])
        self.assertEqual(row_cve_ids("GHSA-aaaa-bbbb-cccc", "GHSA-aaaa-bbbb-cccc", '["CVE-2024-0001"]'),
                         ["CVE-2024-0001"])

    def test_enrich_by_cve_and_ghsa_alias(self):
        conn = _db([
            {"threat_id": "NVD-CVE-2026-42208", "canonical_id": "CVE-2026-42208"},
            {"threat_id": "GHSA-2222-3333-4444", "canonical_id": "GHSA-2222-3333-4444",
             "aliases": ["CVE-2024-0001"]},
            {"threat_id": "EUVD-1", "title": "Mentions CVE-2024-0001 in the title only"},
            {"threat_id": "SYN-CVE-2024-0001", "is_synthetic": 1},
            {"threat_id": "NVD-CVE-2020-9999", "kev_date_added": "2020-01-01"},
        ])
        stats = enrich_kev(conn, self.entries)
        rows = dict(conn.execute("SELECT threat_id, kev_date_added FROM threats").fetchall())
        self.assertEqual(rows["NVD-CVE-2026-42208"], "2026-11-20")
        self.assertEqual(rows["GHSA-2222-3333-4444"], "2024-02-02")
        self.assertIsNone(rows["EUVD-1"])            # title never searched
        self.assertIsNone(rows["SYN-CVE-2024-0001"])  # synthetic never enriched
        self.assertIsNone(rows["NVD-CVE-2020-9999"])  # no longer listed: reset
        self.assertEqual(stats["matched_rows"], 2)

    def test_partial_catalog_does_not_reset(self):
        conn = _db([{"threat_id": "NVD-CVE-2020-9999", "kev_date_added": "2020-01-01"}])
        enrich_kev(conn, self.entries, reset_missing=False)
        self.assertEqual(conn.execute("SELECT kev_date_added FROM threats").fetchone()[0], "2020-01-01")


if __name__ == "__main__":
    unittest.main()
