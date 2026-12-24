"""Vague E step 1: affected ranges from OSV, NVD and CNA records (pure
functions, fixed records in each source's published format, no network)."""

import json
import sqlite3
import unittest

from core import affected_ranges as AR

OSV = {
    "id": "GHSA-xxxx-yyyy-zzzz", "modified": "2026-11-02T10:00:00Z",
    "affected": [
        {"package": {"ecosystem": "PyPI", "name": "langchain"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.0.325"},
                                                     {"introduced": "0.1.0"}, {"fixed": "0.1.4"}]}],
         "versions": ["0.0.1", "0.0.2"]},
        {"package": {"ecosystem": "npm", "name": "langchain"},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "0.2.1"}]}]},
        {"package": {"ecosystem": "PyPI", "name": "unfixed"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}]}]},
        {"package": {"ecosystem": "PyPI", "name": "gitonly"},
         "ranges": [{"type": "GIT", "repo": "https://github.com/x/y", "events": [{"introduced": "abc"},
                                                                                {"fixed": "def"},
                                                                                {"limit": "fff"}]}]},
    ],
}

NVD = {
    "id": "CVE-2026-0001", "lastModified": "2026-11-05T12:00:00.000",
    "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:langchain:langchain:*:*:*:*:*:python:*:*",
         "versionStartIncluding": "0.1.0", "versionEndExcluding": "0.1.4"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:acme:chat:*:*:*:*:*:*:*:*",
         "versionStartExcluding": "2.0", "versionEndIncluding": "2.5"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:acme:chat:1.2.3:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"},
        {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
    ]}]}],
}

CNA = {
    "cveMetadata": {"cveId": "CVE-2026-0002", "dateUpdated": "2026-11-06T08:00:00Z"},
    "containers": {"cna": {"affected": [
        {"vendor": "acme", "product": "agent", "collectionURL": "https://pypi.org", "packageName": "acme-agent",
         "versions": [{"version": "0", "lessThan": "1.4.2", "status": "affected", "versionType": "python"},
                      {"version": "1.4.2", "status": "unaffected"}]},
        {"vendor": "acme", "product": "server",
         "versions": [{"version": "2.1.0", "status": "affected", "versionType": "semver"},
                      {"version": "before 3.0", "status": "affected", "versionType": "custom"},
                      {"version": "n/a", "status": "affected"}]},
    ]}},
}


class TestOsv(unittest.TestCase):
    def setUp(self):
        self.rows = AR.from_osv(OSV)

    def test_intervals_from_events(self):
        lc = [(r["introduced"], r["fixed"], r["last_affected"]) for r in self.rows
              if r["package_name"] == "langchain" and r["ecosystem"] == "PyPI" and not r["exact_versions"]]
        self.assertEqual(lc, [("0", "0.0.325", None), ("0.1.0", "0.1.4", None)])
        npm = [r for r in self.rows if r["ecosystem"] == "npm"][0]
        self.assertEqual((npm["range_type"], npm["introduced"], npm["fixed"], npm["last_affected"]),
                         ("semver", "0", None, "0.2.1"))
        self.assertTrue(all(r["introduced_inclusive"] == 1 for r in self.rows if r["introduced"]))

    def test_listed_versions_unfixed_and_git(self):
        listed = [r for r in self.rows if r["exact_versions"]]
        self.assertEqual(json.loads(listed[0]["exact_versions"]), ["0.0.1", "0.0.2"])
        unfixed = [r for r in self.rows if r["package_name"] == "unfixed"][0]
        self.assertEqual((unfixed["introduced"], unfixed["fixed"], unfixed["last_affected"]), ("1.0", None, None))
        self.assertTrue(AR.is_structured(unfixed))  # every version from 1.0, no fix yet
        git = [r for r in self.rows if r["range_type"] == "git"]
        self.assertEqual([(g["introduced"], g["fixed"]) for g in git], [("abc", "def")])  # 'limit' is not a fix
        self.assertFalse(AR.is_structured(git[0]))
        self.assertTrue(all(r["source"] == "osv" and r["source_modified_at"] == "2026-11-02T10:00:00Z"
                            for r in self.rows))

    def test_end_before_start_and_open_start(self):
        self.assertEqual(AR._osv_intervals([{"fixed": "1.0"}]),
                         [{"introduced": "0", "fixed": "1.0", "last_affected": None}])
        self.assertEqual(AR._osv_intervals([{"introduced": "1"}, {"introduced": "2"}, {"fixed": "3"}]),
                         [{"introduced": "1", "fixed": None, "last_affected": None},
                          {"introduced": "2", "fixed": "3", "last_affected": None}])


class TestNvd(unittest.TestCase):
    def setUp(self):
        self.rows = AR.from_nvd(NVD)

    def test_bounds_exact_version_and_platform_ignored(self):
        got = {(r["cpe_vendor"], r["cpe_product"], r["introduced"], r["introduced_inclusive"], r["fixed"],
                r["last_affected"], r["exact_versions"]) for r in self.rows}
        self.assertEqual(got, {
            ("langchain", "langchain", "0.1.0", 1, "0.1.4", None, None),
            ("acme", "chat", "2.0", 0, None, "2.5", None),
            ("acme", "chat", None, None, None, None, '["1.2.3"]'),
            ("acme", "widget", "0", 1, None, None, None),
        })  # the non-vulnerable Linux platform is not a range
        widget = [r for r in self.rows if r["cpe_product"] == "widget"][0]
        self.assertFalse(AR.is_structured(widget))  # '*' with no bound says nothing
        self.assertTrue(all(r["range_type"] == "cpe" and r["source"] == "nvd" for r in self.rows))

    def test_parse_cpe_escapes(self):
        c = AR.parse_cpe(r"cpe:2.3:a:vendor\:x:prod:1.0:rc1:*:*:*:*:*:*")
        self.assertEqual((c["vendor"], c["product"], c["version"], c["update"]), ("vendor:x", "prod", "1.0", "rc1"))
        self.assertIsNone(AR.parse_cpe("cpe:/a:old:format"))


class TestCna(unittest.TestCase):
    def test_structured_only_free_text_kept_raw(self):
        rows = AR.from_cna(CNA)
        pkg = [r for r in rows if r["package_name"] == "acme-agent"]
        self.assertEqual([(r["ecosystem"], r["range_type"], r["introduced"], r["fixed"]) for r in pkg],
                         [("PyPI", "ecosystem", "0", "1.4.2")])  # 'unaffected' entry is not a range
        server = [r for r in rows if r["cpe_product"] == "server"]
        self.assertEqual(sorted(r["range_type"] for r in server), ["semver", "text", "text"])
        exact = [r for r in server if r["range_type"] == "semver"][0]
        self.assertEqual(json.loads(exact["exact_versions"]), ["2.1.0"])
        for t in (r for r in server if r["range_type"] == "text"):
            self.assertFalse(AR.is_structured(t))
            self.assertIsNone(t["fixed"])
            self.assertIn("version", json.loads(t["raw"]))
        self.assertTrue(all(r["source_modified_at"] == "2026-11-06T08:00:00Z" for r in rows))


class TestSchema(unittest.TestCase):
    def test_reload_is_idempotent_by_key(self):
        conn = sqlite3.connect(":memory:")
        conn.executescript(AR.SCHEMA)
        rows = AR.from_osv(OSV) + AR.from_nvd(NVD) + AR.from_cna(CNA)
        sql = (f"INSERT OR IGNORE INTO affected_ranges ({', '.join(AR.COLUMNS)}) "
               f"VALUES ({', '.join('?' for _ in AR.COLUMNS)})")
        for _ in range(2):
            conn.executemany(sql, [tuple({**r, "threat_id": "T-1", "collected_at": "now"}[c] for c in AR.COLUMNS)
                                   for r in rows])
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM affected_ranges").fetchone()[0], len(rows))
        self.assertEqual(len({r["range_key"] for r in rows}), len(rows))
        with self.assertRaises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO affected_ranges (threat_id, source, range_type, collected_at, range_key) "
                         "VALUES ('T', 'euvd', 'cpe', 'now', 'k')")


if __name__ == "__main__":
    unittest.main()
