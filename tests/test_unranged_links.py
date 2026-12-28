"""
A vulnerability that names an inventoried product but has no version range
is shown "a verifier", reason « aucune plage de versions connue », with the
level that tied it (maintainer decision 2026-12-28): by package (with its
ecosystem), by a CPE of the verified table, by a CNA name of the verified
table. Never by the name alone, a product alias or a description; a group
that has a range is judged on its ranges and never counted twice.
Temporary database, no network.
"""

import os
import shutil
import sqlite3
import tempfile
import unittest

from core import affected_ranges as AR
from core import component_match as M
from core import scan_report as R
from core.inventory import manual
from pipeline.process import create_database

IDENTITY = {
    "by_package": {("PyPI", "praisonai"): {"cpe": {("praison", "praisonai")}, "cna": {("mervinpraison", "praisonai")}},
                   ("PyPI", "some-lib"): {"cpe": {("acme", "some_lib")}, "cna": set()}},
    "by_name": {}, "repositories": set(), "repository_links": {},
}


class TestUnrangedLinks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        create_database(self.db)
        self.c = sqlite3.connect(self.db)
        rows = [  # threat_id, source, canonical_id, vendor, product, product_source, advisory_status
            ("GHSA-pkg1-0000-0001", "GHSA", "CVE-2026-90001", None, "PyPI/langflow", "package", None),
            ("NVD-CVE-2026-90002", "NVD", "CVE-2026-90002", "praison", "praisonai", "cpe", None),
            ("EUVD-2026-90003", "EUVD", "CVE-2026-90003", "MervinPraison", "PraisonAI", "cna", None),
            # generic names, in no verified table: tie nothing
            ("EUVD-2026-90004", "EUVD", "CVE-2026-90004", "acme", "core", "cna", None),
            ("EUVD-2026-90005", "EUVD", "CVE-2026-90005", None, "agent", "cna", None),
            # withdrawn: left out
            ("NVD-CVE-2026-90006", "NVD", "CVE-2026-90006", "praison", "praisonai", "cpe", "withdrawn"),
            # a group WITH a range (OSV row) and a duplicate naming the product by CPE: judged once, on the range
            ("GHSA-rng1-0000-0007", "GHSA", "CVE-2026-90007", None, "PyPI/some-lib", "package", None),
            ("NVD-CVE-2026-90007", "NVD", "CVE-2026-90007", "acme", "some_lib", "cpe", None),
        ]
        for tid, src, cid, vendor, product, psrc, status in rows:
            self.c.execute("INSERT INTO threats (threat_id, title, source, canonical_id, vendor, product, "
                           "product_source, advisory_status, item_type, is_synthetic, ai_relevant) "
                           "VALUES (?, 't', ?, ?, ?, ?, ?, ?, 'vulnerability', 0, 1)",
                           (tid, src, cid, vendor, product, psrc, status))
        full = {k: None for k in AR.KEY_FIELDS}
        full.update(threat_id="GHSA-rng1-0000-0007", source="osv", ecosystem="PyPI", package_name="some-lib",
                    range_type="ecosystem", introduced="0", fixed="2.0", collected_at="2026-12-24", range_key="k")
        self.c.execute(f"INSERT INTO affected_ranges ({', '.join(AR.COLUMNS)}) VALUES "
                       f"({', '.join('?' for _ in AR.COLUMNS)})", tuple(full.get(k) for k in AR.COLUMNS))
        self.c.commit()

    def tearDown(self):
        self.c.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def findings(self, comp):
        res = M.evaluate(self.c, [comp], identity=IDENTITY)["components"][0]
        return res, {f["vulnerability"]: f for f in res["findings"]}

    def test_by_package_with_its_ecosystem(self):
        res, got = self.findings(manual("langflow", "1.0.0", ecosystem="PyPI"))
        f = got["CVE-2026-90001"]
        self.assertEqual((f["verdict"], f["reason"], f["link"]), ("to_verify", "no_version_range", "package"))
        self.assertEqual(M.CASE_NONE_FOUND, res["status"])            # known to the catalogue, nothing proven
        # the same name in another ecosystem ties nothing
        self.assertEqual(self.findings(manual("langflow", "1.0.0", ecosystem="npm"))[1], {})

    def test_by_cpe_and_by_cna_of_the_verified_table(self):
        _, got = self.findings(manual("praisonai", "2.0.0", ecosystem="PyPI"))
        self.assertEqual(got["CVE-2026-90002"]["link"], "cpe")
        self.assertEqual(got["CVE-2026-90003"]["link"], "cna")
        self.assertNotIn("CVE-2026-90006", got)                         # withdrawn

    def test_by_the_components_own_cpe(self):
        comp = manual("praisonai", "2.0.0", cpe="cpe:2.3:a:praison:praisonai:2.0.0:*:*:*:*:*:*:*")
        _, got = self.findings(comp)
        self.assertEqual(got["CVE-2026-90002"]["link"], "cpe")
        self.assertNotIn("CVE-2026-90003", got)                         # CNA names need the table (an ecosystem)

    def test_a_generic_name_ties_nothing(self):
        for comp in (manual("core", "1.0", ecosystem="PyPI"), manual("agent", "1.0", ecosystem="PyPI"),
                     manual("agent", "1.0"), manual("praisonai", "2.0.0")):
            self.assertEqual(self.findings(comp)[1], {}, comp["name"])

    def test_a_vulnerability_with_a_range_is_not_counted_twice(self):
        _, got = self.findings(manual("some-lib", "1.5", ecosystem="PyPI"))
        self.assertEqual(list(got), ["CVE-2026-90007"])
        self.assertEqual(got["CVE-2026-90007"]["verdict"], "affected")  # judged on its range
        self.assertNotIn("link", got["CVE-2026-90007"])

    def test_the_report_says_the_level(self):
        ev = M.evaluate(self.c, [manual("praisonai", "2.0.0", ecosystem="PyPI")], identity=IDENTITY)
        rows = {x["vulnerability"]: x for x in R.components_to_verify(ev)}
        self.assertEqual(rows["NVD-CVE-2026-90002"]["missing"], "aucune plage de versions connue (rattachée par CPE)")
        self.assertEqual(rows["EUVD-2026-90003"]["missing"], "aucune plage de versions connue (rattachée par CNA)")
        self.assertEqual(rows["EUVD-2026-90003"]["link"], "cna")


if __name__ == "__main__":
    unittest.main()
