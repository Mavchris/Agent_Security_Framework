"""Vague E step 4: version comparators and component matching (temporary
database, no network)."""

import json
import os
import shutil
import sqlite3
import tempfile
import unittest

from core import affected_ranges as AR
from core import component_match as M
from core import versions as V
from core.data_quality import ensure_columns
from core.inventory import _component, manual
from pipeline.process import create_database


class TestVersions(unittest.TestCase):
    def test_pep440(self):
        c = lambda a, b: V.compare("pep440", a, b)  # noqa: E731
        self.assertEqual(c("1.0rc1", "1.0"), -1)
        self.assertEqual(c("1.0", "1.0.0"), 0)
        self.assertEqual(c("1.0.post1", "1.0"), 1)
        self.assertEqual(c("0.0.247", "0.0.246"), 1)
        with self.assertRaises(V.Unreadable):
            c("latest", "1.0")

    def test_semver_precedence(self):
        c = lambda a, b: V.compare("semver", a, b)  # noqa: E731
        order = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
                 "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"]
        for a, b in zip(order, order[1:]):
            self.assertEqual(c(a, b), -1, (a, b))
        self.assertEqual(c("v1.2.3", "1.2.3"), 0)          # Go writes v1.2.3
        self.assertEqual(c("1.2.3+build.5", "1.2.3"), 0)   # build metadata ignored
        self.assertEqual(c("2026.10.2", "2026.9.30"), 1)
        for bad in ("1.2", "1.0.x", "^1.2.3"):
            with self.assertRaises(V.Unreadable):
                c(bad, "1.0.0")

    def test_cpe(self):
        c = lambda a, b: V.compare("cpe", a, b)  # noqa: E731
        self.assertEqual(c("1.2", "1.2.0"), 0)
        self.assertEqual(c("2.10.3", "2.9.9"), 1)
        for bad in ("0.11.5 rc0", "1.0-beta", "2026-01-01"):
            with self.assertRaises(V.Unreadable):
                c(bad, "1.0")


def _r(**kw):
    base = dict(id=kw.pop("id", 1), threat_id="T", source="osv", package_type="package", ecosystem="PyPI",
                package_name="pkg", cpe_vendor=None, cpe_product=None, range_type="ecosystem", introduced=None,
                introduced_inclusive=None, fixed=None, last_affected=None, exact_versions=None, raw=None,
                group_id="CVE-1", advisory_status="published", is_synthetic=0, item_type="vulnerability")
    base.update(kw)
    return base


EXACT = _component("pkg", "PyPI", "1.2.0", "exact", "==1.2.0", "test")


class TestJudge(unittest.TestCase):
    def j(self, comp, *ranges, ambiguous=False):
        return M.judge(comp, [(r, "name") for r in ranges], ambiguous)

    def test_a_last_affected_version_alone_never_proves_not_affected(self):
        # maintainer decision 2026-12-27: "not affected" needs a fixed version in at least one source,
        # or a version before the introduction
        only_last = _r(introduced="0", last_affected="1.1")
        r = self.j(EXACT, only_last)
        self.assertEqual((r["verdict"], r["reason"]), ("to_verify", "no_fix_published"))
        nvd_last = _r(id=2, source="nvd", ecosystem=None, introduced="0", last_affected="1.1")
        self.assertEqual(self.j(EXACT, only_last, nvd_last)["reason"], "no_fix_published")
        fixed_elsewhere = _r(id=3, source="nvd", ecosystem=None, introduced="0", fixed="1.2")
        self.assertEqual(self.j(EXACT, only_last, fixed_elsewhere)["verdict"], "not_affected")
        before_start = _r(id=4, introduced="1.5", last_affected="1.9")
        self.assertEqual(self.j(EXACT, before_start)["verdict"], "not_affected")
        says_in = _r(id=5, source="nvd", ecosystem=None, introduced="0", fixed="1.3")
        r = self.j(EXACT, only_last, says_in)
        self.assertEqual((r["verdict"], r["reason"]), ("to_verify", "sources_disagree"))   # never "affected" alone

    def test_bounds(self):
        rng = _r(introduced="1.0", introduced_inclusive=1, fixed="1.2.0")
        self.assertEqual(self.j(EXACT, rng)["verdict"], "not_affected")      # fixed: first version NOT affected
        rng = _r(introduced="1.0", introduced_inclusive=1, last_affected="1.2.0")
        self.assertEqual(self.j(EXACT, rng)["verdict"], "affected")          # last_affected: inclusive
        rng = _r(source="nvd", ecosystem=None, introduced="1.2.0", introduced_inclusive=0, fixed="2.0")
        self.assertEqual(self.j(EXACT, rng)["verdict"], "not_affected")      # versionStartExcluding
        rng = _r(introduced="1.2.0", introduced_inclusive=1, fixed="2.0")
        self.assertEqual(self.j(EXACT, rng)["verdict"], "affected")

    def test_prerelease_and_no_fix(self):
        rc = _component("pkg", "PyPI", "1.2.0rc1", "exact", "==1.2.0rc1", "test")
        self.assertEqual(self.j(rc, _r(introduced="0", fixed="1.2.0"))["verdict"], "affected")
        self.assertEqual(self.j(EXACT, _r(introduced="0"))["verdict"], "affected")  # no fix yet

    def test_several_branches(self):
        a = _r(id=1, introduced="0", fixed="1.1.5")
        b = _r(id=2, introduced="1.2.0", fixed="1.2.3")
        self.assertEqual(self.j(EXACT, a, b)["verdict"], "affected")
        later = _component("pkg", "PyPI", "1.1.9", "exact", "==1.1.9", "test")
        self.assertEqual(self.j(later, a, b)["verdict"], "not_affected")

    def test_to_verify_reasons(self):
        rng = _r(introduced="0", fixed="2.0")
        spec = _component("pkg", "PyPI", None, "range", ">=1.0", "test")
        self.assertEqual(self.j(spec, rng)["reason"], "version_not_exact")
        bad = _component("pkg", "PyPI", "1.0.x", "exact", "1.0.x", "test")
        self.assertEqual(self.j(bad, rng)["reason"], "version_unreadable")
        text = _r(source="cna", range_type="text", raw='{"version": "before 2.0"}')
        self.assertEqual(self.j(EXACT, text)["reason"], "unstructured_range")
        every = _r(source="nvd", ecosystem=None, range_type="cpe", introduced="0")
        self.assertEqual(self.j(EXACT, every)["reason"], "unstructured_range")   # NVD '*' with no bound
        maven = _r(ecosystem="Maven", introduced="0", fixed="2.0")
        self.assertEqual(self.j(_component("pkg", "Maven", "1.0", "exact", "1.0", "t"), maven)["reason"],
                         "no_comparator")
        self.assertEqual(self.j(EXACT, rng, ambiguous=True)["reason"], "identity_ambiguous")

    def test_sources_disagree_and_listed_only(self):
        osv = _r(id=1, introduced="0", fixed="1.5")
        nvd = _r(id=2, source="nvd", ecosystem=None, range_type="cpe", introduced="0", last_affected="1.1")
        self.assertEqual(self.j(EXACT, osv, nvd)["reason"], "sources_disagree")
        listed = _r(id=3, source="nvd", ecosystem=None, range_type="cpe", exact_versions=["0.9"])
        self.assertEqual(self.j(EXACT, osv, listed)["verdict"], "affected")      # a list is no "not affected"
        self.assertEqual(self.j(EXACT, listed)["reason"], "listed_versions_only")
        star = _r(id=4, source="cna", exact_versions=["0"])
        self.assertEqual(self.j(EXACT, star)["reason"], "unstructured_range")    # "0" means every version

    def test_withdrawn_never_affected(self):
        w = _r(introduced="0", advisory_status="withdrawn")
        self.assertIsNone(self.j(EXACT, w)["verdict"])
        self.assertEqual(self.j(EXACT, w, _r(id=2, introduced="0", fixed="1.0"))["verdict"], "not_affected")


class TestCnaTextAndNotations(unittest.TestCase):
    def test_parse_cna_text(self):
        p = M.parse_cna_text
        self.assertEqual(p('{"version": ">= 1.87.0, < 1.100.4", "status": "affected"}'),
                         {"introduced": "1.87.0", "introduced_inclusive": 1, "fixed": "1.100.4"})
        self.assertEqual(p('{"version": "< 1.88.6"}'), {"introduced": "0", "introduced_inclusive": 1, "fixed": "1.88.6"})
        self.assertEqual(p('{"version": "<= 1.4.3"}')["last_affected"], "1.4.3")
        self.assertEqual(p('{"version": "unspecified", "lessThan": "0.3.15"}')["fixed"], "0.3.15")
        self.assertEqual(p('{"version": "0.4.17", "lessThanOrEqual": "*"}'),
                         {"introduced": "0.4.17", "introduced_inclusive": 1})          # every later version
        self.assertIsNone(p('{"version": "unspecified", "lessThanOrEqual": "latest"}'))  # every version: text
        self.assertIsNone(p('{"version": "before 2.0"}'))
        self.assertIsNone(p('{"version": "n/a"}'))

    def test_cna_text_takes_part_and_text_blocks_not_affected(self):
        osv = _r(id=1, introduced="1.91.0", fixed="1.100.4")
        cna = _r(id=2, source="cna", ecosystem=None, range_type="text", raw='{"version": ">= 1.87.0, < 1.100.4"}')
        v = _component("pkg", "PyPI", "1.90.0", "exact", "==1.90.0", "t")
        self.assertEqual(TestJudge.j(self, v, osv, cna)["reason"], "sources_disagree")
        free = _r(id=3, source="cna", ecosystem=None, range_type="text", raw='{"version": "all versions before 2"}')
        late = _component("pkg", "PyPI", "1.100.4", "exact", "==1.100.4", "t")
        self.assertEqual(TestJudge.j(self, late, osv)["verdict"], "not_affected")
        self.assertEqual(TestJudge.j(self, late, osv, free)["reason"], "unstructured_range")  # a doubt: to verify

    def test_listed_version_in_cpe_notation(self):
        nvd = _r(source="nvd", ecosystem=None, range_type="cpe", exact_versions=["5.1.0 beta8"])
        beta8 = _component("ai", "npm", "5.1.0-beta.8", "exact", "5.1.0-beta.8", "t")
        final = _component("ai", "npm", "5.1.0", "exact", "5.1.0", "t")
        self.assertEqual(TestJudge.j(self, beta8, nvd)["verdict"], "affected")
        self.assertEqual(TestJudge.j(self, final, nvd)["reason"], "listed_versions_only")
        one = _r(source="cna", ecosystem=None, range_type="semver", introduced="5.0.51", introduced_inclusive=1,
                 last_affected="5.0.51")                                   # start = end: a listed version
        self.assertEqual(TestJudge.j(self, _component("ai", "npm", "5.0.40", "exact", "5.0.40", "t"), one)["reason"],
                         "listed_versions_only")


class TestEvaluate(unittest.TestCase):
    """Identity on a temporary database: purl / name, the verified table (CPE), name alone, group inheritance."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        create_database(self.db)
        c = sqlite3.connect(self.db)
        ensure_columns(c)
        c.executescript(AR.SCHEMA)
        for tid, src, cid, dup in (("GHSA-aaaa-bbbb-cccc", "GHSA", "CVE-2026-1", None),
                                   ("NVD-CVE-2026-1", "NVD", "CVE-2026-1", 1),
                                   ("NVD-CVE-2026-2", "NVD", "CVE-2026-2", None)):
            c.execute("INSERT INTO threats (threat_id, title, description, source, item_type, canonical_id, "
                      "duplicate_of, ai_relevant, is_synthetic, severity, advisory_status) "
                      "VALUES (?, 't', 'd', ?, 'vulnerability', ?, ?, 1, 0, 'high', 'published')", (tid, src, cid, dup))
        rows = [dict(threat_id="GHSA-aaaa-bbbb-cccc", source="osv", ecosystem="PyPI", package_name="Some_Lib",
                     range_type="ecosystem", introduced="0", fixed="2.0"),
                dict(threat_id="NVD-CVE-2026-2", source="nvd", ecosystem=None, package_name=None,
                     cpe_vendor="acme", cpe_product="some_lib", range_type="cpe", introduced="1.0",
                     introduced_inclusive=1, fixed="1.5")]
        for r in rows:
            full = {k: None for k in AR.KEY_FIELDS}
            full.update(r, collected_at="2026-12-24", range_key=r["threat_id"])
            c.execute(f"INSERT INTO affected_ranges ({', '.join(AR.COLUMNS)}) VALUES "
                      f"({', '.join('?' for _ in AR.COLUMNS)})", tuple(full.get(k) for k in AR.COLUMNS))
        c.commit()
        c.close()
        self.identity = {"by_package": {("PyPI", "some-lib"): {"cpe": {("acme", "some_lib")}, "cna": set()}},
                         "by_name": {("cpe", "acme", "some_lib"): {("PyPI", "some-lib")}}}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_it(self, comps, identity=None):
        c = sqlite3.connect(f"file:{self.db}?mode=ro", uri=True)
        try:
            return M.evaluate(c, comps, identity=identity if identity is not None else self.identity)
        finally:
            c.close()

    def test_purl_then_table_and_group_inheritance(self):
        comp = _component("some-lib", "PyPI", "1.2", "exact", "==1.2", "cyclonedx", purl="pkg:pypi/some-lib@1.2")
        res = self.run_it([comp])["components"][0]
        by = {f["vulnerability"]: f for f in res["findings"]}
        self.assertEqual(by["CVE-2026-1"]["verdict"], "affected")
        # one finding per duplicate group: its reference row, with every member (the NVD twin too)
        self.assertEqual(by["CVE-2026-1"]["reference"], "GHSA-aaaa-bbbb-cccc")
        self.assertEqual(sorted(by["CVE-2026-1"]["members"]), ["GHSA-aaaa-bbbb-cccc", "NVD-CVE-2026-1"])
        self.assertEqual(by["CVE-2026-1"]["evidence"][0]["identity"], "purl")
        self.assertEqual(by["CVE-2026-2"]["verdict"], "affected")            # through the verified CPE table
        self.assertEqual(by["CVE-2026-2"]["evidence"][0]["identity"], "cpe")
        self.assertEqual(res["status"], "vulnerabilities_found")
        none = self.run_it([comp], identity={"by_package": {}, "by_name": {}})["components"][0]
        self.assertEqual([f["vulnerability"] for f in none["findings"]], ["CVE-2026-1"])  # no table: no CPE

    def test_homonym_and_name_alone(self):
        npm = _component("some-lib", "npm", "1.2.0", "exact", "1.2.0", "package-lock")
        self.assertEqual(self.run_it([npm])["components"][0]["status"], "not_covered")
        alone = manual("some_lib", "1.2")
        res = self.run_it([alone])["components"][0]
        self.assertEqual({f["reason"] for f in res["findings"]}, {"identity_ambiguous"})
        # matched but nothing proven: no known vulnerability found, with its points to verify
        self.assertEqual((res["status"], res["to_verify"]), ("no_known_vulnerability_found", len(res["findings"])))
        out = self.run_it([npm, alone, _component("some-lib", "PyPI", "1.2", "exact", "==1.2", "t",
                                                  purl="pkg:pypi/some-lib@1.2")])["summary"]
        self.assertEqual(out["cases"], {"vulnerabilities_found": 1, "no_known_vulnerability_found": 1,
                                        "not_covered": 1})
        self.assertEqual(out["with_points_to_verify"], 1)

    def test_same_cve_ranges_of_the_component_are_evaluated(self):
        c = sqlite3.connect(self.db)
        full = {k: None for k in AR.KEY_FIELDS}
        full.update(threat_id="GHSA-aaaa-bbbb-cccc", source="cna", cpe_vendor="other", cpe_product="Some-Lib",
                    package_name="Some-Lib", range_type="text", raw='{"version": "< 1.1"}', collected_at="x",
                    range_key="cna1")
        c.execute(f"INSERT INTO affected_ranges ({', '.join(AR.COLUMNS)}) VALUES ({', '.join('?' for _ in AR.COLUMNS)})",
                  tuple(full.get(k) for k in AR.COLUMNS))
        c.commit()
        c.close()
        comp = _component("some-lib", "PyPI", "1.2", "exact", "==1.2", "t")
        f = {x["vulnerability"]: x for x in self.run_it([comp])["components"][0]["findings"]}["CVE-2026-1"]
        # the CNA of the same CVE names some-lib too and says < 1.1: the sources disagree on 1.2
        self.assertEqual(f["reason"], "sources_disagree")
        self.assertIn("same_cve_name", {e["identity"] for e in f["evidence"]})

    def test_repository_name_is_never_a_proof(self):
        """Maintainer rule 2026-12-24: a CNA naming a repository of several packages (not this one)
        gives "a verifier" when it disagrees, and nothing when it agrees."""
        c = sqlite3.connect(self.db)
        full = {k: None for k in AR.KEY_FIELDS}
        full.update(threat_id="GHSA-aaaa-bbbb-cccc", source="cna", cpe_vendor="acme", cpe_product="acme/mono",
                    range_type="semver", introduced="0", fixed="1.1", collected_at="x", range_key="cna-repo")
        c.execute(f"INSERT INTO affected_ranges ({', '.join(AR.COLUMNS)}) VALUES ({', '.join('?' for _ in AR.COLUMNS)})",
                  tuple(full.get(k) for k in AR.COLUMNS))
        c.commit()
        c.close()
        repo = {**self.identity, "repositories": {("cna", "acme", "acme/mono")}}

        def finding(version, identity):
            comp = _component("some-lib", "PyPI", version, "exact", "==" + version, "t")
            return {x["vulnerability"]: x for x in self.run_it([comp], identity)["components"][0]["findings"]}["CVE-2026-1"]

        # 1.5: OSV says in (< 2.0), the repository says out (< 1.1): not proven either way
        f = finding("1.5", repo)
        self.assertEqual((f["verdict"], f["reason"]), ("to_verify", "identity_repository"))
        self.assertIn("repository", {e["identity"] for e in f["evidence"]})
        # 1.0: both say in: affected on the OSV proof alone
        self.assertEqual(finding("1.0", repo)["verdict"], "affected")
        # without the repository list, the same single product counts as a source: they disagree
        self.assertEqual(finding("1.5", self.identity)["reason"], "sources_disagree")

    def test_identity_file_loads(self):
        path = os.path.join(self.tmp, "ident.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"entries": [{"ecosystem": "PyPI", "name": "Some_Lib",
                                    "cpe": [{"vendor": "ACME", "product": "some_lib", "cves": 2, "proof": []}]}]}, f)
        ident = M.load_identity(path)
        self.assertEqual(ident["by_package"][("PyPI", "some-lib")]["cpe"], {("acme", "some_lib")})
        self.assertEqual(ident["by_name"][("cpe", "acme", "some_lib")], {("PyPI", "some-lib")})
        self.assertEqual(ident["repositories"], set())


if __name__ == "__main__":
    unittest.main()
