"""
Vague D1bis: source deactivation (MITRE ATT&CK), record_flags markers,
item_type, severity not_applicable and the ArXiv abstract refresh - on
temporary databases, never data/threats.db; no network.
"""

import importlib.util
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from core.data_quality import DEFAULT_VIEW_SQL, DISABLED_SOURCES, item_type_for

ROOT = Path(__file__).resolve().parent.parent


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / "maintenance" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


flag_mod = _load("flag_rows_2026_12")
item_mod = _load("backfill_item_type_2026_12")
sev_mod = _load("severity_not_applicable_2026_12")
arxiv_mod = _load("refresh_arxiv_abstracts_2026_12")


class _TempDB(unittest.TestCase):
    ROWS = [
        ("MITRE-T1055", "MITRE ATT&CK", "Process Injection", "critical", "estimated", 0, "x"),
        ("MITRE-T1059", "MITRE ATT&CK", "Command Interpreter", "high", "estimated", 0, "x"),
        ("NVD-CVE-2024-1", "NVD", "vLLM flaw", "high", "cvss", 0, "x"),
        ("GH-1", "GitHub", "repo", "critical", "estimated", 0, "x"),
        ("ARX-2403.04957v1", "ArXiv", "paper", "medium", "default", 0, "A" * 1000),
        ("CENSYS-1", "Censys", "placeholder", "high", "manual", 1, "x"),
        ("ATLAS-AML.CS0000", "MITRE ATLAS", "case study", "unknown", "not_applicable", 0, "x"),
        ("MAL-2026-1", "OSV", "Malicious code", "unknown", "not_applicable", 0, "x"),
    ]

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        self.logs = os.path.join(self.tmp, "logs")
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT UNIQUE, source TEXT, "
                     "title TEXT, severity TEXT, severity_source TEXT, is_synthetic BOOLEAN, description TEXT)")
        conn.executemany("INSERT INTO threats (threat_id, source, title, severity, severity_source, is_synthetic, "
                         "description) VALUES (?,?,?,?,?,?,?)", self.ROWS)
        conn.commit()
        conn.close()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def q(self, sql, params=()):
        conn = sqlite3.connect(self.db)
        rows = conn.execute(sql, params).fetchall()
        conn.close()
        return rows

    def schema(self):
        return [r[1] for r in self.q("PRAGMA table_info(threats)")]


class TestDeactivation(_TempDB):

    def test_attack_is_disabled_in_the_pipeline(self):
        self.assertIn("MITRE ATT&CK", DISABLED_SOURCES)
        from tests.test_pipeline import _make_threat, _mocked_scrapers
        from pipeline.process import run_pipeline
        fresh = os.path.join(self.tmp, "pipeline.db")             # full schema via create_database
        threat = _make_threat("MITRE ATT&CK", 1, threat_id="MITRE-T9999")
        with _mocked_scrapers({"MitreAttackScraper": [threat]}) as mocks:
            run_pipeline(only=["MITRE ATT&CK"], db_path=fresh)  # named explicitly: still disabled
            mocks["MitreAttackScraper"].return_value.fetch_techniques.assert_not_called()
        with _mocked_scrapers({"MitreAttackScraper": [threat]}) as mocks:
            run_pipeline(only=["MITRE ATT&CK"], db_path=fresh, include_disabled=True)
            mocks["MitreAttackScraper"].return_value.fetch_techniques.assert_called_once()
        conn = sqlite3.connect(fresh)
        n = conn.execute("SELECT COUNT(*) FROM threats WHERE threat_id='MITRE-T9999'").fetchone()[0]
        conn.close()
        self.assertEqual(n, 1)

    def test_cnvd_fstec_and_jvn_are_off_by_default_certfr_stays(self):
        """Maintainer decisions 2026-12-27: CNVD and FSTEC, licence not verified; JVN, no relevant row in
        the view and quoting requires a notice not given. Rows kept, out of the default view; the CIRCL
        scraper skips the three sub-sources unless include_disabled. CERT-FR stays on."""
        from core.views import _CLAUSES
        self.assertIn("CNVD", DISABLED_SOURCES)
        self.assertIn("FSTEC", DISABLED_SOURCES)
        self.assertIn("JVN", DISABLED_SOURCES)
        self.assertNotIn("CERT-FR", DISABLED_SOURCES)
        conn = sqlite3.connect(self.db)
        conn.execute("ALTER TABLE threats ADD COLUMN record_flags TEXT")
        conn.executemany("INSERT INTO threats (threat_id, source, title, is_synthetic) VALUES (?,?,?,0)",
                         [("CNVD-2026-1", "CNVD", "x"), ("BDU:2026-1", "FSTEC", "x"), ("JVNDB-2026-1", "JVN", "x"),
                          ("CERTFR-2026-AVI-1", "CERT-FR", "x")])
        conn.commit()
        conn.close()
        clause = _CLAUSES["include_disabled_sources"]
        shown = {r[0] for r in self.q(f"SELECT threat_id FROM threats WHERE {clause}")}
        self.assertNotIn("CNVD-2026-1", shown)
        self.assertNotIn("BDU:2026-1", shown)
        self.assertNotIn("JVNDB-2026-1", shown)
        self.assertIn("CERTFR-2026-AVI-1", shown)
        self.assertEqual(self.q("SELECT COUNT(*) FROM threats WHERE source IN ('CNVD', 'FSTEC', 'JVN')"), [(3,)])  # kept

        from tests.test_pipeline import _mocked_scrapers
        from pipeline.process import run_pipeline
        fresh = os.path.join(self.tmp, "pipeline.db")
        for include_disabled, expected in ((False, ["certfr_avis"]),
                                           (True, ["cnvd", "fstec", "jvndb", "certfr_avis"])):
            with _mocked_scrapers() as mocks:
                run_pipeline(only=["CIRCL"], db_path=fresh, include_disabled=include_disabled)
                fetch = mocks["CIRCLVulnerabilityLookupScraper"].return_value.fetch_vulnerabilities
                fetch.assert_called_once()
                self.assertEqual(fetch.call_args.kwargs["sources"], expected)

    def test_include_disabled_help_names_every_disabled_source(self):
        """The --help text was stale (it named MITRE ATT&CK only); it is now built from DISABLED_SOURCES."""
        import subprocess
        import sys
        out = subprocess.run([sys.executable, str(ROOT / "pipeline" / "process.py"), "--help"], cwd=str(ROOT),
                             capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        help_text = " ".join(out.stdout.split())
        start = help_text.index("--include-disabled ")
        entry = help_text[start:help_text.index("--db ", start)]
        for source in DISABLED_SOURCES:
            self.assertIn(source, entry)
        self.assertIn("CIRCL sub-sources CNVD, FSTEC, JVN", entry)
        self.assertNotIn("replaced by MITRE ATLAS)", entry)

    def test_flag_by_source_keeps_rows_and_default_view_excludes_them(self):
        dry = flag_mod.flag_rows(self.db, "source_disabled", source="MITRE ATT&CK", log_dir=self.logs)
        self.assertEqual(dry["to_flag"], 2)
        self.assertNotIn("record_flags", self.schema())          # dry run: not even the schema
        rep = flag_mod.flag_rows(self.db, "source_disabled", source="MITRE ATT&CK", apply=True, log_dir=self.logs)
        self.assertTrue(os.path.exists(rep["backup"]) and os.path.exists(rep["log"]))
        self.assertEqual(self.q("SELECT COUNT(*) FROM threats"), [(len(self.ROWS),)])   # nothing deleted
        visible = {r[0] for r in self.q(f"SELECT threat_id FROM threats WHERE {DEFAULT_VIEW_SQL}")}
        self.assertNotIn("MITRE-T1055", visible)
        self.assertNotIn("CENSYS-1", visible)                    # synthetic
        self.assertIn("NVD-CVE-2024-1", visible)
        again = flag_mod.flag_rows(self.db, "source_disabled", source="MITRE ATT&CK", apply=True, log_dir=self.logs)
        self.assertEqual(again["to_flag"], 0)

    def test_flags_accumulate_and_unknown_ids_abort(self):
        flag_mod.flag_rows(self.db, "role_review", ids=["MITRE-T1055"], apply=True, log_dir=self.logs)
        flag_mod.flag_rows(self.db, "source_disabled", ids=["MITRE-T1055"], apply=True, log_dir=self.logs)
        self.assertEqual(json.loads(self.q("SELECT record_flags FROM threats WHERE threat_id='MITRE-T1055'")[0][0]),
                         ["role_review", "source_disabled"])
        rep = flag_mod.flag_rows(self.db, "no_cve_reference", ids=["NVD-CVE-2024-1", "NOPE-1"], apply=True,
                                 log_dir=self.logs)
        self.assertEqual(rep["status"], "aborted_missing_ids")
        self.assertIsNone(self.q("SELECT record_flags FROM threats WHERE threat_id='NVD-CVE-2024-1'")[0][0])
        with self.assertRaises(ValueError):
            flag_mod.flag_rows(self.db, "invented_flag", ids=["GH-1"])


class TestItemType(_TempDB):

    def test_mapping(self):
        self.assertEqual(item_type_for("OSV", "MAL-2026-1"), "incident")
        self.assertEqual(item_type_for("OSV", "PYSEC-2024-1"), "vulnerability")
        self.assertEqual(item_type_for("MITRE ATLAS", "ATLAS-AML.CS0001"), "incident")
        self.assertEqual(item_type_for("MITRE ATLAS", "ATLAS-AML.T0051"), "technique")
        self.assertEqual(item_type_for("GitHub", "GH-1"), "tool")
        self.assertEqual(item_type_for("ArXiv", "ARX-1"), "research")
        self.assertEqual(item_type_for("Censys", "CENSYS-1"), "placeholder")
        self.assertEqual(item_type_for("OpenCTI", "OPENCTI-1"), "placeholder")
        self.assertIsNone(item_type_for("Unknown feed", "X-1"))

    def test_backfill_dry_run_then_apply(self):
        dry = item_mod.backfill(self.db)
        self.assertNotIn("item_type", self.schema())
        self.assertEqual((dry["to_write"], dry["left_null"]), (8, 0))
        rep = item_mod.backfill(self.db, apply=True, log_dir=self.logs)
        self.assertTrue(os.path.exists(rep["backup"]))
        got = dict(self.q("SELECT threat_id, item_type FROM threats"))
        self.assertEqual((got["MAL-2026-1"], got["GH-1"], got["CENSYS-1"]), ("incident", "tool", "placeholder"))
        self.assertEqual(item_mod.backfill(self.db)["to_write"], 0)


class TestSeverityNotApplicable(_TempDB):

    def test_github_arxiv_only_with_previous_values_logged(self):
        self.assertEqual(sev_mod.migrate(self.db)["to_change"], 2)
        self.assertEqual(self.q("SELECT severity FROM threats WHERE threat_id='GH-1'"), [("critical",)])
        rep = sev_mod.migrate(self.db, apply=True, log_dir=self.logs)
        got = {r[0]: r[1:] for r in self.q("SELECT threat_id, severity, severity_source FROM threats")}
        self.assertEqual(got["GH-1"], ("unknown", "not_applicable"))
        self.assertEqual(got["ARX-2403.04957v1"], ("unknown", "not_applicable"))
        self.assertEqual(got["NVD-CVE-2024-1"], ("high", "cvss"))
        with open(rep["log"], encoding="utf-8") as f:
            self.assertIn("critical", f.read())                     # old value kept in the log
        self.assertEqual(sev_mod.migrate(self.db)["to_change"], 0)


def _atom(entries):
    body = "".join(f"<entry><id>http://arxiv.org/abs/{i}</id><summary>{s}</summary></entry>" for i, s in entries)
    return MagicMock(content=f'<feed xmlns="http://www.w3.org/2005/Atom">{body}</feed>'.encode(),
                     raise_for_status=MagicMock())


class TestArxivRefresh(_TempDB):

    def test_refresh_full_abstract(self):
        get = MagicMock(return_value=_atom([("2403.04957v1", "A" * 1000 + " and the rest of the abstract.")]))
        rep = arxiv_mod.refresh(self.db, apply=True, get=get, pause=0, log_dir=self.logs)
        self.assertEqual(rep["counts"], {"refreshed": 1})
        self.assertEqual(self.q("SELECT length(description) FROM threats WHERE source='ArXiv'"), [(1030,)])
        with open(rep["log"], encoding="utf-8") as f:
            self.assertEqual(json.load(f)["trial"][0]["status"], "refreshed")

    def test_mismatch_in_trial_aborts_without_writing(self):
        get = MagicMock(return_value=_atom([("2403.04957v1", "A completely different paper " * 50)]))
        rep = arxiv_mod.refresh(self.db, apply=True, get=get, pause=0, log_dir=self.logs)
        self.assertEqual(rep["status"], "aborted_after_trial")
        self.assertEqual(self.q("SELECT length(description) FROM threats WHERE source='ArXiv'"), [(1000,)])
        self.assertFalse([f for f in os.listdir(self.tmp) if f.endswith(".bak")])


if __name__ == "__main__":
    unittest.main()
