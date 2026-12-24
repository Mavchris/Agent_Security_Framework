"""Vague E step 5: the verification set is well formed, and the identity
table builder keeps only proven, one-to-one names (temporary database, no
network). The measure itself runs on the real database:
scripts/measure_component_verification.py."""

import importlib.util
import json
import os
import shutil
import sqlite3
import tempfile
import unittest

from core import affected_ranges as AR
from core.data_quality import ensure_columns
from pipeline.process import create_database

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# SHA-256 of the sealed held-out half, LF line endings (never update it to make a test pass)
HOLDOUT_SHA256 = "16d2e903daf8052b195b154fc1b3d02ed2576ed30d685b80542cd24234483334"


def _load(name, *path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, *path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestHoldout(unittest.TestCase):
    """The held-out half: 20 new pairs drawn at random, with their reading of the sources, never
    read by the analysis code (only the measure script opens it, once, after the review)."""

    def test_twenty_new_pairs(self):
        fx = os.path.join(ROOT, "tests", "fixtures")
        with open(os.path.join(fx, "component_verification_holdout.json"), encoding="utf-8") as f:
            doc = json.load(f)
        with open(os.path.join(fx, "component_verification_set.json"), encoding="utf-8") as f:
            first = {c["vulnerability"] for c in json.load(f)["cases"]}
        cases = doc["cases"]
        self.assertEqual(doc["seed"], 20261224)
        self.assertEqual([c["id"] for c in cases], [f"H{i:02d}" for i in range(1, 21)])
        for c in cases:
            self.assertIn(c["expected"], ("affected", "not_affected", "to_verify", "not_reported"), c["id"])
            self.assertTrue(c["why"] and c["links"], c["id"])
            self.assertNotIn(c["vulnerability"], first, c["id"])
        self.assertEqual(len({c["vulnerability"] for c in cases}), 20)

    def test_sealed(self):
        """Sealed after the maintainer's review (2026-12-24): any change to the file breaks this test.
        Line endings are normalized, so a checkout with CRLF gives the same digest."""
        import hashlib
        with open(os.path.join(ROOT, "tests", "fixtures", "component_verification_holdout.json"), "rb") as f:
            data = f.read().replace(b"\r\n", b"\n")
        self.assertEqual(hashlib.sha256(data).hexdigest(), HOLDOUT_SHA256)
        self.assertEqual(json.loads(data)["status"], "reviewed")

    def test_not_read_by_the_analysis(self):
        for name in ("component_match.py", "versions.py", "inventory.py", "affected_ranges.py"):
            with open(os.path.join(ROOT, "core", name), encoding="utf-8") as f:
                self.assertNotIn("holdout", f.read(), name)


class TestSet(unittest.TestCase):
    def test_forty_cases_with_their_sources(self):
        with open(os.path.join(ROOT, "tests", "fixtures", "component_verification_set.json"), encoding="utf-8") as f:
            cases = json.load(f)["cases"]
        self.assertEqual(len(cases), 40)
        self.assertEqual(len({c["id"] for c in cases}), 40)
        for c in cases:
            self.assertIn(c["expected"], ("affected", "not_affected", "to_verify", "not_reported"), c["id"])
            self.assertTrue(c["links"] and all(u.startswith("https://") for u in c["links"].values()), c["id"])
            self.assertTrue(c["why"], c["id"])
        kinds = {c["expected"] for c in cases}
        self.assertEqual(kinds, {"affected", "not_affected", "to_verify", "not_reported"})

    def test_outcome_classes(self):
        m = _load("measure", "scripts", "measure_component_verification.py")
        self.assertEqual(m.classify("not_affected", "affected"), "false_affected")
        self.assertEqual(m.classify("to_verify", "not_affected"), "false_not_affected")
        self.assertEqual(m.classify("affected", "not_reported"), "false_not_affected")
        self.assertEqual(m.classify("affected", "to_verify"), "to_verify_instead_of_firm")
        self.assertEqual(m.classify("to_verify", "to_verify"), "ok")
        self.assertEqual(m.DANGEROUS, ("false_affected", "false_not_affected"))   # objective zero
        self.assertNotIn(m.classify("affected", "to_verify"), m.DANGEROUS)        # prudent, counted apart


class TestIdentityBuilder(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        create_database(self.db)
        c = sqlite3.connect(self.db)
        ensure_columns(c)
        c.executescript(AR.SCHEMA)
        n = 0

        def rng(tid, cid, **kw):
            nonlocal n
            n += 1
            c.execute("INSERT OR IGNORE INTO threats (threat_id, title, description, source, item_type, canonical_id, "
                      "is_synthetic) VALUES (?, 't', 'd', 'X', 'vulnerability', ?, 0)", (tid, cid))
            full = {k: None for k in AR.KEY_FIELDS}
            full.update({"threat_id": tid, "range_type": "ecosystem", "introduced": "0", "fixed": "1.0",
                         "collected_at": "x", "range_key": str(n), **kw})
            c.execute(f"INSERT INTO affected_ranges ({', '.join(AR.COLUMNS)}) VALUES "
                      f"({', '.join('?' for _ in AR.COLUMNS)})", tuple(full.get(k) for k in AR.COLUMNS))

        for i in range(3):     # acme:lib with PyPI/lib in 3 CVEs
            rng(f"GHSA-{i}", f"CVE-2026-{i}", source="osv", ecosystem="PyPI", package_name="lib")
            rng(f"NVD-CVE-2026-{i}", f"CVE-2026-{i}", source="nvd", cpe_vendor="acme", cpe_product="lib",
                range_type="cpe")
        rng("GHSA-9", "CVE-2026-9", source="osv", ecosystem="PyPI", package_name="lib-extra")   # once: not proven
        rng("NVD-CVE-2026-9", "CVE-2026-9", source="nvd", cpe_vendor="acme", cpe_product="lib", range_type="cpe")
        rng("NVD-CVE-2026-8", "CVE-2026-8", source="cna", cpe_vendor="n/a", cpe_product="n/a", range_type="text")
        rng("GHSA-8", "CVE-2026-8", source="osv", ecosystem="PyPI", package_name="lib")
        for i in (20, 21):     # a repository: CNA "acme / acme/mono" for an advisory of two packages
            rng(f"GHSA-{i}", f"CVE-2026-{i}", source="osv", ecosystem="PyPI", package_name="mono-core")
            rng(f"GHSA-{i}", f"CVE-2026-{i}", source="osv", ecosystem="PyPI", package_name="mono-utils")
            rng(f"NVD-CVE-2026-{i}", f"CVE-2026-{i}", source="cna", cpe_vendor="acme", cpe_product="acme/mono",
                range_type="semver")
        c.commit()
        c.close()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_build(self):
        b = _load("ident", "scripts", "maintenance", "build_component_identity_2026_12.py")
        conn = sqlite3.connect(f"file:{self.db}?mode=ro", uri=True)
        try:
            table = b.build(conn)
        finally:
            conn.close()
        entries = {(e["ecosystem"], e["name"]): e for e in table["entries"]}
        self.assertEqual(set(entries), {("PyPI", "lib"), ("PyPI", "mono-core"), ("PyPI", "mono-utils")})  # lib-extra: one CVE
        cpe = entries[("PyPI", "lib")]["cpe"]
        self.assertEqual([(x["vendor"], x["product"], x["cves"]) for x in cpe], [("acme", "lib", 3)])
        self.assertEqual(len(cpe[0]["proof"]), 3)
        self.assertNotIn("cna", entries[("PyPI", "lib")])             # "n/a" is never a name
        # repository names (maintainer rule 2026-12-24): a link only when the name is the package itself
        repos = {(r["kind"], r["vendor"], r["product"]): r["packages"] for r in table["repositories"]}
        self.assertEqual(repos[("cna", "acme", "acme/mono")], ["PyPI/mono-core", "PyPI/mono-utils"])
        self.assertEqual(repos[("cpe", "acme", "lib")], ["PyPI/lib", "PyPI/lib-extra"])
        self.assertNotIn("cna", entries[("PyPI", "mono-core")])
        self.assertEqual([x["product"] for x in entries[("PyPI", "mono-core")]["repository_links"]], ["acme/mono"])
        self.assertTrue(b.names_package(("acme", "lib"), ("PyPI", "lib")))       # lib keeps its CPE link
        self.assertTrue(b.names_package(("pydantic", "pydantic_ai"), ("PyPI", "pydantic-ai")))
        self.assertFalse(b.names_package(("langchain-ai", "langchain"), ("PyPI", "langchain-core")))
        self.assertTrue(b.names_package(("@modelcontextprotocol", "server"), ("npm", "@modelcontextprotocol/server")))


if __name__ == "__main__":
    unittest.main()
