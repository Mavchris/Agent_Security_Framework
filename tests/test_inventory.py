"""Vague E step 3: agent inventory import (untrusted files, no network)."""

import json
import sqlite3
import unittest

from core import inventory as I

CDX = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
    {"type": "library", "name": "LangChain_Core", "version": "0.2.1", "purl": "pkg:pypi/langchain-core@0.2.1"},
    {"type": "library", "name": "express", "version": "4.18.2", "purl": "pkg:npm/express@4.18.2"},
    {"type": "machine-learning-model", "name": "llama3", "version": "8b-q4"},
    {"type": "library", "name": "noversion"},
]})

SPDX = json.dumps({"spdxVersion": "SPDX-2.3", "packages": [
    {"name": "requests", "versionInfo": "2.31.0",
     "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/requests@2.31.0"}]},
    {"name": "mystery", "versionInfo": "NOASSERTION"},
]})

REQS = """# comment
langchain==0.1.4
Flask[async] >= 2.0 ; python_version > "3.8"
numpy
-r other.txt
-e .
git+https://github.com/x/y.git
pkg @ https://example.com/pkg.whl
urllib3===1.26.18
torch==2.*
"""


class TestFormats(unittest.TestCase):
    def test_cyclonedx_skips_models(self):
        r = I.import_file("sbom.json", CDX)
        self.assertEqual(r["provenance"], "cyclonedx")
        names = {c["name"]: c for c in r["components"]}
        self.assertNotIn("llama3", names)
        self.assertEqual(names["langchain-core"]["version_kind"], "exact")
        self.assertEqual(names["langchain-core"]["ecosystem"], "PyPI")
        self.assertEqual(names["express"]["purl"], "pkg:npm/express@4.18.2")
        self.assertEqual(names["noversion"]["version_kind"], "unknown")

    def test_spdx(self):
        r = I.import_file("bom.spdx.json", SPDX)
        got = {c["name"]: (c["version"], c["version_kind"]) for c in r["components"]}
        self.assertEqual(got, {"requests": ("2.31.0", "exact"), "mystery": (None, "unknown")})

    def test_requirements_pins_ranges_and_nothing_followed(self):
        r = I.import_file("requirements.txt", REQS)
        got = {c["name"]: (c["version"], c["version_kind"]) for c in r["components"]}
        self.assertEqual(got, {"langchain": ("0.1.4", "exact"), "flask": (None, "range"), "numpy": (None, "unknown"),
                               "urllib3": ("1.26.18", "exact"), "torch": (None, "range")})
        self.assertEqual(len(r["skipped"]), 4)  # -r, -e, git+, @ URL: reported, never followed
        self.assertEqual(r["components"][0]["purl"], "pkg:pypi/langchain@0.1.4")

    def test_package_json_and_locks(self):
        pj = json.dumps({"dependencies": {"express": "4.18.2", "lodash": "^4.17.0", "local": "file:../x",
                                          "@scope/Pkg": "=1.0.0"}, "devDependencies": {"jest": "*"}})
        r = I.import_file("package.json", pj)
        got = {c["name"]: (c["version"], c["version_kind"]) for c in r["components"]}
        self.assertEqual(got, {"express": ("4.18.2", "exact"), "lodash": (None, "range"),
                               "@scope/pkg": ("1.0.0", "exact"), "jest": (None, "range")})
        self.assertEqual([c["purl"] for c in r["components"] if c["name"] == "@scope/pkg"],
                         ["pkg:npm/%40scope/pkg@1.0.0"])
        lock = json.dumps({"lockfileVersion": 3, "packages": {
            "": {"name": "app"}, "node_modules/express": {"version": "4.18.2"},
            "node_modules/a/node_modules/b": {"version": "1.0.0"}}})
        r = I.import_file("package-lock.json", lock)
        self.assertEqual({(c["name"], c["version"]) for c in r["components"]}, {("express", "4.18.2"), ("b", "1.0.0")})
        poetry = '[[package]]\nname = "LangChain"\nversion = "0.1.4"\n'
        r = I.import_file("poetry.lock", poetry)
        self.assertEqual([(c["name"], c["version"], c["version_kind"]) for c in r["components"]],
                         [("langchain", "0.1.4", "exact")])

    def test_manual_and_ollama(self):
        self.assertEqual(I.manual("vllm", "0.4.2", "PyPI")["version_kind"], "exact")
        self.assertEqual(I.manual("vllm", ">=0.4", "PyPI")["version_kind"], "range")
        self.assertEqual(I.manual("vllm")["version_kind"], "unknown")
        o = I.ollama_component({"version": "0.1.32"})
        self.assertEqual((o["name"], o["version"], o["provenance"]), ("ollama", "0.1.32", "ollama-api"))
        self.assertIsNone(I.ollama_component({"model": "llama3"}))


class TestUntrusted(unittest.TestCase):
    def test_xml_refused(self):
        with self.assertRaises(I.InventoryRejected):
            I.import_file("bom.json", '<?xml version="1.0"?><bom/>')

    def test_size_and_entries_limited(self):
        with self.assertRaises(I.InventoryRejected):
            I.import_file("requirements.txt", "a==1\n" * (I.MAX_BYTES // 5 + 10))
        many = json.dumps({"bomFormat": "CycloneDX", "components": [{"name": f"p{i}", "version": "1"}
                                                                  for i in range(I.MAX_ENTRIES + 1)]})
        with self.assertRaises(I.InventoryRejected):
            I.import_file("sbom.json", many)

    def test_unknown_format_and_bad_json(self):
        with self.assertRaises(I.InventoryRejected):
            I.import_file("setup.py", "import os; os.system('x')")
        with self.assertRaises(I.InventoryRejected):
            I.import_file("sbom.json", "{not json")

    def test_source_file_keeps_only_the_name(self):
        r = I.import_file("C:\\Users\\me\\secret\\requirements.txt", "a==1")
        self.assertEqual(r["source_file"], "requirements.txt")


class TestSchemaAndSnapshot(unittest.TestCase):
    def test_schema_and_snapshot(self):
        conn = sqlite3.connect(":memory:")
        conn.executescript(I.SCHEMA)
        comps = I.import_file("requirements.txt", REQS)["components"]
        cols = ("name", "ecosystem", "purl", "cpe", "version", "version_kind", "version_spec", "provenance",
                "source_file")
        conn.executemany(f"INSERT INTO agent_components (agent_id, added_at, {', '.join(cols)}) "
                         f"VALUES (1, 'now', {', '.join('?' for _ in cols)})", [tuple(c[k] for k in cols) for c in comps])
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM agent_components").fetchone()[0], len(comps))
        snap = I.snapshot(comps, model={"name": "llama3", "quantization": "q4"})
        self.assertEqual(len(snap["components"]), len(comps))
        self.assertIn("not a software component", snap["note"])


if __name__ == "__main__":
    unittest.main()
