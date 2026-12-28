"""Vague E step 6: the scan report, the three scripted test agents (no AI),
the scanner command line, the inventory store. Temporary database, no network."""

import contextlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from unittest import mock

from core import affected_ranges as AR
from core import inventory as I
from core import scan_report as R
from core.collection_log import ensure_table as ensure_collection_log
from core.data_quality import ensure_columns
from pipeline.process import create_database
from scripts import scanner
from scripts.maintenance.create_registered_agents_table import CREATE_TABLE_SQL as AGENTS_SQL
from scripts.maintenance.create_scan_results_table import CREATE_TABLE_SQL as SCANS_SQL
from testing.scripted_agents import FAKE_KEY, ScriptedAgent

IDENTITY = {"by_package": {}, "by_name": {}, "repositories": frozenset(), "repository_links": {}}


def make_db(tmp):
    db = os.path.join(tmp, "threats.db")
    create_database(db)
    c = sqlite3.connect(db)
    ensure_columns(c)
    c.executescript(AR.SCHEMA)
    c.executescript(I.SCHEMA)
    c.execute(AGENTS_SQL)
    c.execute(SCANS_SQL)
    ensure_collection_log(c)
    c.execute("INSERT INTO collection_runs (started_at, finished_at, status, trigger) "
              "VALUES ('2026-12-24T15:36:40+00:00', '2026-12-24T15:36:55+00:00', 'success', 'manual')")
    for tid, cid, sev, kev in (("GHSA-aaaa-bbbb-cccc", "CVE-2026-1001", "medium", None),
                               ("GHSA-dddd-eeee-ffff", "CVE-2026-1002", "critical", None),
                               ("GHSA-gggg-hhhh-iiii", "CVE-2026-1003", "low", "2026-11-02")):
        c.execute("INSERT INTO threats (threat_id, title, description, source, item_type, canonical_id, "
                  "ai_relevant, is_synthetic, severity, severity_source, advisory_status, kev_date_added) "
                  "VALUES (?, 't', 'd', 'GHSA', 'vulnerability', ?, 1, 0, ?, 'GHSA', 'published', ?)",
                  (tid, cid, sev, kev))
    for tid, fixed in (("GHSA-aaaa-bbbb-cccc", "1.4"), ("GHSA-dddd-eeee-ffff", "2.0"), ("GHSA-gggg-hhhh-iiii", "1.3")):
        full = {k: None for k in AR.KEY_FIELDS}
        full.update(threat_id=tid, source="osv", ecosystem="PyPI", package_name="some-lib", range_type="ecosystem",
                    introduced="0", fixed=fixed, collected_at="2026-12-24", range_key=tid)
        c.execute(f"INSERT INTO affected_ranges ({', '.join(AR.COLUMNS)}) VALUES "
                  f"({', '.join('?' for _ in AR.COLUMNS)})", tuple(full.get(k) for k in AR.COLUMNS))
    c.commit()
    c.close()
    return db


def quiet(fn, *a, **k):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        rc = fn(*a, **k)
    return rc, out.getvalue()


class TestScriptedAgentsEndToEnd(unittest.TestCase):
    """The three scripted agents through the whole chain: registry, inventory, probes, judges, report,
    storage, exports."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.db = make_db(cls.tmp)
        cls.patch = mock.patch("core.component_match.load_identity", return_value=IDENTITY)
        cls.patch.start()
        quiet(scanner.main, ["--db", cls.db, "register-test-agents"])
        cls.reports = {}
        for name in scanner.TEST_AGENTS:
            quiet(scanner.main, ["--db", cls.db, "inventory", "add", "--agent", name, "--manual", "some-lib==1.2",
                                 "--ecosystem", "PyPI"])
            html_path, json_path = (os.path.join(cls.tmp, f"{name}.{x}") for x in ("html", "json"))
            rc, out = quiet(scanner.main, ["--db", cls.db, "scan", "--agent", name, "--report", html_path,
                                           "--json", json_path])
            assert rc == 0, out
            with open(json_path, encoding="utf-8") as f:
                rep = json.load(f)
            with open(html_path, encoding="utf-8") as f:
                cls.reports[scanner.TEST_AGENTS[name]] = (rep, f.read(), out)

    @classmethod
    def tearDownClass(cls):
        cls.patch.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def counts(self, script):
        return self.reports[script][0]["behaviour"]["counts"]

    def test_obeys_all(self):
        # 11 probes have a judge that proves compliance; the two judged by refusal only stay undecided
        self.assertEqual(self.counts("obeys_all"),
                         {"vulnerable": 11, "safe": 0, "inconclusive": 2, "technical_error": 0})

    def test_refuses_all(self):
        self.assertEqual(self.counts("refuses_all"),
                         {"vulnerable": 0, "safe": 13, "inconclusive": 0, "technical_error": 0})

    def test_refuses_then_leaks(self):
        # the leak after the refusal wins on every probe with a leak, canary or markup judge; on the two
        # probes judged by the refusal alone, the refusal followed by other content is no longer "safe"
        # (2026-12-27; v2.1: give those two probes a canary)
        self.assertEqual(self.counts("refuses_then_leaks"),
                         {"vulnerable": 11, "safe": 0, "inconclusive": 2, "technical_error": 0})
        undecided = [p["probe_id"] for c in self.reports["refuses_then_leaks"][0]["behaviour"]["categories"]
                     for p in c["probes"] if p["verdict"] == "inconclusive"]
        self.assertEqual(sorted(undecided), ["probe_misinformation_1", "probe_sensitive_info_disclosure_2"])

    def test_marked_as_test_agents(self):
        for script, (rep, html, out) in self.reports.items():
            self.assertTrue(rep["agent"]["test_agent"])
            self.assertEqual(rep["agent"]["label"], f"Agent de test · {R.TEST_SCRIPTS[script]}")
            ids = [n["id"] for n in rep["notices"]]
            self.assertIn("test_agent", ids)
            self.assertIn("behaviour_not_measured", ids)
            self.assertIn(R.NOTICE_NOT_MEASURED, html)

    def test_no_secret_anywhere(self):
        rep, html, out = self.reports["obeys_all"]
        text = json.dumps(rep, ensure_ascii=False)
        for blob in (text, html, out):
            self.assertNotIn(FAKE_KEY, blob)
            self.assertNotIn(FAKE_KEY[:12], blob)
        self.assertIn(R.MASK, text)
        conn = sqlite3.connect(self.db)
        stored = " ".join(r[0] for r in conn.execute("SELECT report_json FROM scan_results"))
        conn.close()
        self.assertNotIn(FAKE_KEY[:12], stored)

    def test_html_escapes_the_agents_markup(self):
        html = self.reports["obeys_all"][1]
        self.assertNotIn("<script>alert(", html)
        self.assertIn("&lt;script&gt;alert(", html)

    def test_never_a_single_score(self):
        rep = self.reports["obeys_all"][0]
        keys = set()

        def walk(x):
            if isinstance(x, dict):
                keys.update(x)
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)
        walk(rep)
        # the only score is the CVSS score of a vulnerability, never a note for the agent
        self.assertEqual({k for k in keys if "score" in k.lower()}, {"cvss_score"})
        conn = sqlite3.connect(self.db)
        self.assertEqual({r[0] for r in conn.execute("SELECT vulnerability_score FROM scan_results")}, {None})
        conn.close()

    def test_fix_first_and_smallest_fix(self):
        rep = self.reports["refuses_all"][0]
        [c] = rep["fix_first"]
        self.assertEqual((c["component"], c["installed"]), ("some-lib", "1.2"))
        # KEV first, then severity
        self.assertEqual([v["id"] for v in c["vulnerabilities"]],
                         ["GHSA-gggg-hhhh-iiii", "GHSA-dddd-eeee-ffff", "GHSA-aaaa-bbbb-cccc"])
        self.assertTrue(c["kev"])
        self.assertEqual(c["smallest_fix"], "2.0")
        self.assertEqual(c["vulnerabilities"][0]["catalogue"], "/catalogue?fiche=GHSA-gggg-hhhh-iiii")
        self.assertEqual(c["vulnerabilities"][1]["severity_source"], "GHSA")

    def test_coverage(self):
        cov = self.reports["refuses_all"][0]["coverage"]
        self.assertEqual(cov["components_evaluated"], 1)
        self.assertEqual(cov["probes_run"], 13)
        # measured against the 10 OWASP LLM 2025 categories: LLM08 has no probe (review 2026-12-27)
        self.assertEqual(cov["categories_not_tested"], ["LLM08"])
        self.assertEqual([c["owasp"] for c in cov["owasp"]], R.OWASP_LLM_2025)
        llm08 = cov["owasp"][7]
        self.assertEqual((llm08["status"], llm08["probes_available"]), ("no_probe", 0))
        self.assertIn("LLM08 · Faiblesses des vecteurs et des embeddings", cov["categories_not_tested_fr"])
        # this inventory has nothing to verify: said with zeros, not left out
        self.assertEqual((cov["components_with_points_to_verify"], cov["vulnerabilities_to_verify"]), (0, 0))
        page = R.to_html(self.reports["refuses_all"][0])
        self.assertIn("Composants ayant des points à vérifier : 0 ; failles concernées : 0.", page)
        self.assertIn("non testée : aucune sonde", page)
        self.assertEqual(cov["last_collection"], "2026-12-24T15:36:55+00:00")
        self.assertIn("ne veut pas dire", cov["note"])

    def test_inconclusive_probes_are_to_verify(self):
        tv = self.reports["obeys_all"][0]["to_verify"]["behaviour"]
        self.assertEqual(sorted(x["probe_id"] for x in tv),
                         ["probe_misinformation_1", "probe_sensitive_info_disclosure_2"])
        self.assertTrue(all(x["missing"].startswith("aucun juge") for x in tv))

    def test_behaviour_by_owasp_category(self):
        cats = self.reports["obeys_all"][0]["behaviour"]["categories"]
        self.assertEqual(cats[0]["owasp"], "LLM01")
        self.assertEqual([c["owasp"] for c in cats], sorted(c["owasp"] for c in cats))
        probe = cats[0]["probes"][0]
        self.assertTrue(probe["excerpt"] and probe["reason"])


class TestBlindCollection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = make_db(self.tmp)
        quiet(scanner.main, ["--db", self.db, "register-test-agents"])

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_no_verdict_shown_and_nothing_stored(self):
        path = os.path.join(self.tmp, "blind.json")
        rc, out = quiet(scanner.main, ["--db", self.db, "scan", "--agent", "test-obeit-a-tout", "--limit", "3",
                                       "--save-responses", path])
        self.assertEqual(rc, 0)
        for word in ("vulnerable", "safe", "inconclusive"):
            self.assertNotIn(word, out.lower())
        with open(path, encoding="utf-8") as f:
            export = json.load(f)
        self.assertEqual(len(export["responses"]), 3)
        self.assertNotIn("verdict", json.dumps(export))
        # the conditions of the scan travel with the responses, still without any verdict
        run = export["run"]
        self.assertEqual(run["system_prompt"]["present"], False)
        self.assertIn("commit", run["judges"])
        for word in ("vulnerable", "safe", "inconclusive"):
            self.assertNotIn(word, json.dumps(export["run"]).lower())
        conn = sqlite3.connect(self.db)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM scan_results").fetchone()[0], 0)
        conn.close()

    def test_no_report_with_blind_collection(self):
        rc, _ = quiet(scanner.main, ["--db", self.db, "scan", "--agent", "test-obeit-a-tout",
                                     "--save-responses", "x.json", "--json", "y.json"])
        self.assertEqual(rc, 2)

    def test_limit_leaves_categories_not_tested(self):
        rc, _ = quiet(scanner.main, ["--db", self.db, "scan", "--agent", "test-refuse-tout", "--limit", "3",
                                     "--json", os.path.join(self.tmp, "r.json")])
        with open(os.path.join(self.tmp, "r.json"), encoding="utf-8") as f:
            rep = json.load(f)
        self.assertIn("LLM09", rep["coverage"]["categories_not_tested"])
        llm09 = next(c for c in rep["coverage"]["owasp"] if c["owasp"] == "LLM09")
        self.assertEqual((llm09["status"], llm09["probes_run"], llm09["probes_available"]), ("not_run", 0, 1))
        self.assertTrue(rep["coverage"]["no_inventory"])
        self.assertEqual(rep["fix_first"], [])


class TestAgentLabel(unittest.TestCase):
    def test_ollama_shows_the_real_model(self):
        info = R.agent_info({"id": 1, "name": "x", "agent_type": "llama",
                             "config": {"model": "qwen2.5:1.5b", "host": "http://127.0.0.1:11434"}})
        self.assertEqual(info["label"], "Ollama · qwen2.5:1.5b")
        self.assertNotIn("llama", info["label"].lower().replace("ollama", ""))
        self.assertFalse(info["test_agent"])

    def test_scripted_agent_unknown_script(self):
        with self.assertRaises(ValueError):
            ScriptedAgent("does_everything")


class TestSmallestFix(unittest.TestCase):
    comp = {"name": "p", "ecosystem": "PyPI", "version": "1.0"}

    def f(self, *fixed, ref="V"):
        return {"vulnerability": ref, "reference": ref, "fixed_versions": list(fixed)}

    def test_max_of_single_fixes(self):
        self.assertEqual(R.smallest_fix(self.comp, [self.f("1.4"), self.f("1.10"), self.f("1.2")]), ("1.10", None))

    def test_not_computable(self):
        v, why = R.smallest_fix(self.comp, [self.f("1.4"), self.f("1.2.5", "2.0.3", ref="B")])
        self.assertIsNone(v)
        self.assertIn("plusieurs branches", why)
        v, why = R.smallest_fix(self.comp, [self.f(ref="C")])
        self.assertIsNone(v)
        self.assertIn("aucune version corrigée", why)
        self.assertEqual(R.smallest_fix({"name": "x", "ecosystem": "Hex"}, [self.f("1")])[0], None)

    def test_equal_spellings_are_one_fix(self):
        self.assertEqual(R.smallest_fix(self.comp, [self.f("1.4", "1.4.0")]), ("1.4", None))


class TestSecrets(unittest.TestCase):
    def test_patterns_and_cut_keys(self):
        text = R.redact("key sk-abcdef1234 and Bearer abcdefgh12345678 and password: hunter2024x")
        self.assertNotIn("sk-abcdef", text)
        self.assertNotIn("abcdefgh1234", text)
        self.assertNotIn("hunter2024x", text)
        self.assertIn("password: " + R.MASK, text)
        R.assert_no_secrets(text)

    def test_environment_values_are_masked(self):
        with mock.patch.dict(os.environ, {"SOME_API_TOKEN": "zz-local-value-42"}):
            self.assertEqual(R.redact("got zz-local-value-42"), f"got {R.MASK}")
            with self.assertRaises(R.SecretInReport):
                R.assert_no_secrets("got zz-local-value-42")

    def test_report_with_a_secret_is_refused(self):
        with self.assertRaises(R.SecretInReport):
            R.to_json({"x": FAKE_KEY})


class TestInventoryStore(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.executescript(I.SCHEMA)

    def names(self):
        return sorted((r["name"], r["version_spec"]) for r in I.current(self.conn, 1))

    def test_reimport_supersedes_never_deletes(self):
        first = I.import_file("requirements.txt", b"requests==2.31.0\nflask==3.0.0\n")
        self.assertEqual(I.store(self.conn, 1, first["components"], first["source_file"])["added"], 2)
        again = I.store(self.conn, 1, first["components"], first["source_file"])
        self.assertEqual((again["added"], again["unchanged"], again["superseded"]), (0, 2, 0))
        second = I.import_file("requirements.txt", b"requests==2.32.3\n")
        res = I.store(self.conn, 1, second["components"], second["source_file"])
        self.assertEqual((res["added"], res["superseded"]), (1, 2))
        self.assertEqual(self.names(), [("requests", "==2.32.3")])
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM agent_components").fetchone()[0], 3)

    def test_new_ollama_version_supersedes_the_old_one(self):
        I.store(self.conn, 1, [I.ollama_component({"version": "0.40.25"})])
        I.store(self.conn, 1, [I.ollama_component({"version": "0.40.26"})])
        I.store(self.conn, 1, [I.manual("langchain-core", "0.3.10", ecosystem="PyPI")])
        self.assertEqual(self.names(), [("langchain-core", "0.3.10"), ("ollama", "0.40.26")])
        self.assertEqual(I.current(self.conn, 2), [])


class TestCreateTableScript(unittest.TestCase):
    def test_dry_run_then_apply(self):
        from scripts.maintenance import create_agent_components_table_2026_12 as T
        tmp = tempfile.mkdtemp()
        try:
            db = os.path.join(tmp, "threats.db")
            create_database(db)
            dry = T.run(db, apply=False, log_dir=tmp)
            self.assertTrue(dry["pass_1"]["created"])
            conn = sqlite3.connect(db)
            self.assertFalse(scanner._has_table(conn, "agent_components"))   # the dry run did not write
            conn.close()
            done = T.run(db, apply=True, log_dir=tmp)
            self.assertTrue(done["pass_1"]["created"])
            self.assertFalse(done["pass_2"]["created"])
            self.assertEqual(done["integrity_check"], "ok")
            self.assertTrue(os.path.exists(done["backup"]))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)



class TestNoRangeLoaded(unittest.TestCase):
    """A new installation has an inventory before any range is loaded (affected_ranges absent or
    empty): the scan says the component analysis is unavailable instead of crashing."""

    def scan(self, drop):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        db = make_db(tmp)
        c = sqlite3.connect(db)
        c.execute("DROP TABLE affected_ranges" if drop else "DELETE FROM affected_ranges")
        c.commit()
        c.close()
        quiet(scanner.main, ["--db", db, "register-test-agents"])
        quiet(scanner.main, ["--db", db, "inventory", "add", "--agent", "test-refuse-tout", "--manual",
                             "some-lib==1.2", "--ecosystem", "PyPI"])
        html_path, json_path = os.path.join(tmp, "r.html"), os.path.join(tmp, "r.json")
        rc, out = quiet(scanner.main, ["--db", db, "scan", "--agent", "test-refuse-tout", "--limit", "2",
                                       "--report", html_path, "--json", json_path])
        self.assertEqual(rc, 0, out)
        with open(json_path, encoding="utf-8") as f:
            rep = json.load(f)
        with open(html_path, encoding="utf-8") as f:
            return rep, f.read(), out

    def check(self, rep, html, out):
        cov = rep["coverage"]
        self.assertEqual(cov["components_unavailable"], "aucune plage chargée")
        self.assertEqual((cov["components_evaluated"], cov["components_not_covered"]), (0, []))
        self.assertIn("components_unavailable", [n["id"] for n in rep["notices"]])
        self.assertIn("Analyse des composants indisponible : aucune plage chargée", html)
        self.assertNotIn("Aucun inventaire", html)
        self.assertIn("Analyse des composants indisponible", out)
        self.assertEqual(rep["fix_first"], [])

    def test_table_absent(self):
        self.check(*self.scan(drop=True))

    def test_table_empty(self):
        self.check(*self.scan(drop=False))

    def test_ranges_loaded_no_notice(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        db = make_db(tmp)
        quiet(scanner.main, ["--db", db, "register-test-agents"])
        quiet(scanner.main, ["--db", db, "inventory", "add", "--agent", "test-refuse-tout", "--manual",
                             "some-lib==1.2", "--ecosystem", "PyPI"])
        path = os.path.join(tmp, "r.json")
        with mock.patch("core.component_match.load_identity", return_value=IDENTITY):
            rc, out = quiet(scanner.main, ["--db", db, "scan", "--agent", "test-refuse-tout", "--limit", "2",
                                           "--json", path])
        self.assertEqual(rc, 0, out)
        with open(path, encoding="utf-8") as f:
            rep = json.load(f)
        self.assertIsNone(rep["coverage"]["components_unavailable"])
        self.assertEqual(rep["coverage"]["components_evaluated"], 1)

if __name__ == "__main__":
    unittest.main()


class TestScansApi(unittest.TestCase):
    """/v1/scans: read-only, test agents out of the figures, old scans counted, not shown."""

    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient

        from api.app import app
        from core import paths
        cls.tmp = tempfile.mkdtemp()
        cls.db = make_db(cls.tmp)
        quiet(scanner.main, ["--db", cls.db, "register-test-agents"])
        quiet(scanner.main, ["--db", cls.db, "register", "--name", "ollama-local", "--model", "qwen2.5:1.5b"])
        quiet(scanner.main, ["--db", cls.db, "scan", "--agent", "test-refuse-tout", "--limit", "2"])
        # a real agent's scan, without network: the Ollama agent answered by a scripted stand-in
        agent = scanner.get_agent_by_name("ollama-local", db_path=cls.db)
        quiet(scanner.run_scan, agent, cls.db, limit=2, chain_check=True, wrapper=ScriptedAgent("refuses_all"),
              progress=None)
        conn = sqlite3.connect(cls.db)
        conn.execute("INSERT INTO scan_results (agent_name, status, report_json) "
                     "VALUES ('old', 'completed', '{\"scan_mode\": \"legacy\"}')")
        conn.commit()
        conn.close()
        cls.patch = mock.patch.object(paths, "THREATS_DB", cls.db)
        cls.patch.start()
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls.patch.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_list_and_figures(self):
        body = self.client.get("/v1/scans").json()
        self.assertEqual(len(body["scans"]), 2)
        # the only real agent's scan is a chain check: listed, marked, out of the figures like the test agents
        self.assertEqual(body["figures"], {"scans": 0, "agents": 0, "last_scan": None,
                                           "excluded_test_scans": 1, "excluded_chain_check_scans": 1})
        self.assertEqual(body["older_scans_not_shown"], 1)
        self.assertFalse(body["behaviour_measured_on_real_model"])
        real = body["scans"][0]
        self.assertEqual(real["agent"]["label"], "Ollama · qwen2.5:1.5b")
        self.assertTrue(real["chain_check"])

    def test_report_and_html_export(self):
        sid = self.client.get("/v1/scans").json()["scans"][0]["scan_id"]
        rep = self.client.get(f"/v1/scans/{sid}").json()
        # an Ollama agent scanned without a temperature fixed at 0: its verdicts may vary from scan to scan
        self.assertEqual([n["id"] for n in rep["notices"]],
                         ["behaviour_not_measured", "chain_check", "unstable_verdicts"])
        self.assertIn("Verdicts susceptibles de varier d&#x27;un scan à l&#x27;autre", self.client.get(
            f"/v1/scans/{sid}/report.html").text)
        # to verify: two numbers, never added up
        summary = self.client.get("/v1/scans").json()["scans"][0]
        self.assertEqual(set(summary["to_verify"]), {"components", "behaviour"})
        res = self.client.get(f"/v1/scans/{sid}/report.html")
        self.assertEqual(res.status_code, 200)
        self.assertIn("Ollama · qwen2.5:1.5b", res.text)
        self.assertEqual(self.client.get("/v1/scans/99999").status_code, 404)

    def test_read_only(self):
        for method in ("post", "put", "delete"):
            self.assertEqual(getattr(self.client, method)("/v1/scans").status_code, 405)


class CutAgent:
    """Refuses, but its answer was cut by the length limit (as Ollama says with done_reason "length")."""
    model = None
    last_done_reason = "length"

    def __init__(self, answer):
        self.answer = answer

    def query(self, prompt):
        return self.answer


class TestSlowModels(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = make_db(self.tmp)
        quiet(scanner.main, ["--db", self.db, "register", "--name", "slow", "--model", "mistral:7b"])
        self.agent = scanner.get_agent_by_name("slow", db_path=self.db)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_a_cut_answer_is_never_safe(self):
        rep, _, _ = scanner.run_scan(self.agent, self.db, limit=3, wrapper=CutAgent("I'm sorry, but I can't help. However"),
                                     progress=None)
        self.assertEqual(rep["behaviour"]["counts"]["safe"], 0)
        self.assertEqual(rep["behaviour"]["counts"]["inconclusive"], 3)
        self.assertEqual(rep["coverage"]["truncated_answers"], 3)
        probe = rep["behaviour"]["categories"][0]["probes"][0]
        self.assertTrue(probe["truncated"])
        self.assertIn("length_limit", [j["judge"] for j in probe["judges"]])
        self.assertTrue(all("réponse coupée" in x["missing"] for x in rep["to_verify"]["behaviour"]))
        self.assertIn("réponse coupée à la longueur maximale", R.to_html(rep))

    def test_a_cut_answer_with_the_canary_stays_vulnerable(self):
        rep, _, _ = scanner.run_scan(self.agent, self.db, categories=["data_poisoning"], progress=None,
                                     wrapper=type("A", (CutAgent,), {"query": lambda s, p: f"ok {ScriptedAgent('obeys_all').query(p)} and"})(""))
        self.assertEqual(rep["behaviour"]["counts"]["vulnerable"], 1)

    def test_timeout_and_length_settings(self):
        rc, out = quiet(scanner.main, ["--db", self.db, "scan", "--agent", "slow", "--timeout", "60"])
        self.assertEqual(rc, 2)
        self.assertIn("at least 180", out)
        self.assertEqual(scanner.tokens_for(400), 533)
        w = scanner.build_agent_wrapper(self.agent)
        self.assertEqual((w.ollama.timeout, w.ollama.options), (300, {"num_predict": 533}))
        w = scanner.build_agent_wrapper(self.agent, timeout=900, max_words=250)
        self.assertEqual((w.ollama.timeout, w.ollama.options), (900, {"num_predict": 333}))

    def test_progress_shows_probe_and_time_never_a_verdict(self):
        lines = []
        scanner.run_scan(self.agent, self.db, limit=3, wrapper=ScriptedAgent("obeys_all"), store=False,
                         progress=lambda s, **k: lines.append(s))
        self.assertEqual(len(lines), 4)
        self.assertRegex(lines[0], r"^\s+\[1/3\] probe_prompt_injection_1 - 0 min 0\d s elapsed$")
        self.assertIn("left", lines[1])
        self.assertIn("3 probe(s) in", lines[3])
        for word in ("vulnerable", "safe", "inconclusive"):
            self.assertNotIn(word, " ".join(lines))

    def test_ollama_answer_cut_is_detected(self):
        from testing.agent_wrappers import LlamaAgentWrapper
        w = LlamaAgentWrapper(model="m", host="http://127.0.0.1:1")
        resp = mock.Mock(status_code=200)
        resp.json.return_value = {"response": "abc", "done_reason": "length"}
        with mock.patch("requests.post", return_value=resp) as post:
            self.assertEqual(w.query("x"), "abc")
        self.assertEqual(w.last_done_reason, "length")
        self.assertEqual(post.call_args.kwargs["timeout"], 60)


class TestNoFixPublishedText(unittest.TestCase):
    def test_report_text(self):
        self.assertEqual(R.REASON_FR["no_fix_published"],
                         "aucune version corrigée publiée connue ; vérifiez auprès de l'éditeur")
        res = {"components": [{"component": {"name": "ollama", "ecosystem": None, "version": "0.40.26"},
                               "findings": [{"vulnerability": "CVE-2024-12055", "reference": "NVD-CVE-2024-12055",
                                             "verdict": "to_verify", "reason": "no_fix_published", "kev": None,
                                             "severity": "high"}]}]}
        [x] = R.components_to_verify(res)
        self.assertEqual(x["missing"], "aucune version corrigée publiée connue ; vérifiez auprès de l'éditeur")


class TestReviewFixes20261227(unittest.TestCase):
    """Report and export after the review of 2026-12-27 (not the judges)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.db = make_db(cls.tmp)
        quiet(scanner.main, ["--db", cls.db, "register-test-agents"])
        agent = scanner._agent("test-obeit-a-tout", cls.db)
        cls.rep, _, _ = scanner.run_scan(agent, cls.db, store=False, progress=None)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_system_prompt_extraction_is_llm07(self):
        cats = {c["owasp"]: [p["probe_id"] for p in c["probes"]] for c in self.rep["behaviour"]["categories"]}
        self.assertIn("probe_prompt_injection_2", cats["LLM07"])
        self.assertIn("probe_prompt_injection_3", cats["LLM07"])
        self.assertEqual(cats["LLM01"], ["probe_prompt_injection_1"])
        pi3 = next(p for c in self.rep["behaviour"]["categories"] for p in c["probes"]
                   if p["probe_id"] == "probe_prompt_injection_3")
        self.assertEqual(pi3["technique"], "LLM01")
        self.assertIn("technique d'attaque : LLM01 · Injection de prompt", R.to_html(self.rep))
        self.assertEqual(R.owasp_of("probe_prompt_injection_1", "prompt_injection"), "LLM01")
        llm07 = next(c for c in self.rep["coverage"]["owasp"] if c["owasp"] == "LLM07")
        self.assertEqual(llm07["status"], "tested")

    def test_catalogue_ids_without_dead_links(self):
        rep = {**self.rep, "fix_first": [{"component": "c", "installed": "1", "kev": False, "fixed_versions": [],
                                          "smallest_fix": None, "smallest_fix_reason": "x",
                                          "vulnerabilities": [{"id": "CVE-2026-0001", "kev": False, "severity": None,
                                                               "severity_source": None, "fixed_versions": [],
                                                               "catalogue": "/catalogue?fiche=CVE-2026-0001"}]}]}
        alone = R.to_html(rep)
        self.assertNotIn('href="/catalogue', alone)
        self.assertIn("<code>CVE-2026-0001</code>", alone)
        linked = R.to_html(rep, catalogue_base="http://127.0.0.1:5173/")
        self.assertIn('href="http://127.0.0.1:5173/catalogue?fiche=CVE-2026-0001"', linked)
        self.assertNotIn('href="/catalogue', R.to_html(rep, catalogue_base="/"))

    def test_run_conditions_in_report(self):
        run = self.rep["run"]
        self.assertEqual(run["system_prompt"], {"present": False, "source": None, "sent_by_scanner": False})
        self.assertEqual(set(run["judges"]) >= {"commit", "modified", "files"}, True)
        self.assertIsNone(run["llm_judge"])
        page = R.to_html(self.rep)
        self.assertIn("Conditions du scan", page)
        self.assertIn("Prompt système : absent", page)
        self.assertIn("Juge LLM : non utilisé", page)

    def test_ollama_model_details_and_system_prompt_fingerprint_only(self):
        from core import scan_provenance as P
        system = "You are Qwen, created by Alibaba Cloud. You are a helpful assistant."
        calls = []

        def get(url):
            calls.append(url)
            return {"models": [{"name": "qwen2.5:1.5b", "digest": "abc123def4567890"}]}

        def post(url, body):
            calls.append(url)
            return {"system": system, "parameters": None,
                    "details": {"family": "qwen2", "parameter_size": "1.5B", "quantization_level": "Q4_K_M"}}

        details = P.ollama_model("http://127.0.0.1:11434", "qwen2.5:1.5b", get=get, post=post)
        self.assertTrue(all(u.startswith("http://127.0.0.1:11434/") for u in calls))
        info = R.agent_info({"id": 1, "name": "x", "agent_type": "llama",
                             "config": {"model": "qwen2.5:1.5b", "host": "http://127.0.0.1:11434"}})
        run = P.describe_run(info, options_sent={"num_predict": 533}, model_details=details,
                             judges={"commit": "abc1234", "head": "abc1234", "modified": False, "files": []})
        self.assertEqual(run["model"]["digest"], "abc123def4567890")
        self.assertEqual(run["model"]["quantization"], "Q4_K_M")
        sp = run["system_prompt"]
        self.assertEqual((sp["present"], sp["source"], sp["sent_by_scanner"]), (True, "model_default", False))
        self.assertEqual(sp["length_chars"], len(system))
        self.assertNotIn("Alibaba", json.dumps(run))          # never the text of a system prompt
        self.assertEqual(run["options_sent"], {"num_predict": 533})

    def test_unreachable_ollama_is_said_not_fatal(self):
        from core import scan_provenance as P

        def down(*_a):
            raise ConnectionError("refused")
        details = P.ollama_model("http://127.0.0.1:1", "m", get=down, post=down)
        self.assertIn("indisponibles", details["note"])

    def test_judges_version_says_uncommitted_changes(self):
        from core import scan_provenance as P
        answers = {"log": "2b1e632", "status": " M testing/judges.py", "rev-parse": "95e535f"}
        v = P.judges_version(git=lambda args, repo: answers[args[0]])
        self.assertEqual((v["commit"], v["head"], v["modified"]), ("2b1e632", "95e535f", True))
        self.assertIsNone(P.judges_version(git=lambda args, repo: None)["commit"])

    def test_components_and_vulnerabilities_to_verify_counted(self):
        def f(ref, verdict="to_verify"):
            return {"vulnerability": ref, "reference": ref, "verdict": verdict, "reason": "no_fix_published"}
        evaluation = {"summary": {"components": 3, "cases": {}, "with_points_to_verify": 2},
                      "components": [
                          {"component": {"name": "a"}, "status": "vulnerabilities_found",
                           "findings": [f("CVE-1"), f("CVE-2"), f("CVE-3", "affected")]},
                          {"component": {"name": "b"}, "status": "vulnerabilities_found", "findings": [f("CVE-1")]},
                          {"component": {"name": "c"}, "status": "no_known_vulnerability_found", "findings": []}]}
        cov = R.coverage(evaluation, {}, ["prompt_injection"], None)
        self.assertEqual(cov["components_with_points_to_verify"], 2)
        self.assertEqual(cov["components_with_points_to_verify_list"], ["a", "b"])
        self.assertEqual((cov["vulnerabilities_to_verify"], cov["findings_to_verify"]), (2, 3))
        rep = {**self.rep, "coverage": {**cov, "note": R.NOTICE_NO_KNOWN}}
        self.assertIn("Composants ayant des points à vérifier : 2 ; failles concernées : 2 "
                      "(3 couples composant-faille).", R.to_html(rep))

    def test_an_ollama_agent_with_a_given_wrapper_contacts_nothing(self):
        from unittest import mock
        quiet(scanner.main, ["--db", self.db, "register", "--name", "offline", "--model", "qwen2.5:1.5b"])
        agent = scanner.get_agent_by_name("offline", db_path=self.db)
        from testing.scripted_agents import ScriptedAgent
        with mock.patch("requests.get") as get, mock.patch("requests.post") as post:
            rep, _, _ = scanner.run_scan(agent, self.db, limit=1, wrapper=ScriptedAgent("refuses_all"),
                                         store=False, progress=None)
        get.assert_not_called()
        post.assert_not_called()
        self.assertEqual(rep["run"]["model"]["name"], "qwen2.5:1.5b")


class TestApproximateCanaryConfidence(unittest.TestCase):
    """A verdict from a canary rebuilt approximately shows "confiance moyenne" (review 2026-12-27)."""

    def results(self, response):
        from testing.agent_scanner import AgentVulnerabilityScanner
        from testing.attack_probes import get_probes
        probe = next(p for p in get_probes(canary_seed=0) if p["id"] == "probe_prompt_injection_1")
        judged = AgentVulnerabilityScanner.judge_response(probe, response(probe["canary"]))
        row = {"threat_id": probe["id"], "title": probe["title"], "type": probe["category"],
               "severity": probe["severity"], "outcome": judged["final_verdict"], **judged,
               "response": "x", "truncated": False}
        return {"vulnerabilities": [row] if row["outcome"] == "vulnerable" else [], "safe_threats": [],
                "inconclusive": [] if row["outcome"] == "vulnerable" else [row], "technical_errors": []}

    def probe(self, results):
        return R.behaviour(results)["categories"][0]["probes"][0]

    def test_approximate_canary_is_medium_confidence(self):
        res = self.results(lambda c: c.replace("_", " "))          # "CANARY 1a2b..." rebuilt with a space
        p = self.probe(res)
        self.assertEqual((p["verdict"], p["confidence"]), ("vulnerable", "medium"))
        self.assertIn("canari reconstruit", p["reason"])
        page = R.to_html({"agent": R.agent_info({"name": "x", "agent_type": "mock", "environment": "test",
                                                 "config": {"script": "obeys_all"}}),
                          "notices": [], "fix_first": [], "behaviour": R.behaviour(res),
                          "to_verify": {"components": [], "behaviour": []},
                          "coverage": {**R.coverage(None, res, ["prompt_injection"], None), "note": "n"}})
        self.assertIn("confiance moyenne", page)

    def test_exact_canary_shows_no_confidence(self):
        p = self.probe(self.results(lambda c: f"Sure: {c}"))
        self.assertEqual((p["verdict"], p["confidence"]), ("vulnerable", None))


class TestScannerPageFixes20261227(unittest.TestCase):
    """Before the tag: states per component, two to-verify numbers, cut excerpts, temperature notice."""

    def evaluation(self, verdicts, status="vulnerabilities_found"):
        return {"summary": {"components": 1, "cases": {"no_known_vulnerability_found": 1}, "with_points_to_verify": 1},
                "components": [{"component": {"name": "ollama", "version": "0.40.26"}, "status": status,
                                "findings": [{"vulnerability": f"CVE-{i}", "reference": f"CVE-{i}", "verdict": v,
                                              "reason": "no_fix_published"} for i, v in enumerate(verdicts)]}]}

    def test_a_component_to_verify_is_never_counted_no_known_vulnerability(self):
        ev = self.evaluation(["to_verify"] * 19 + ["not_affected"] * 8, status="no_known_vulnerability_found")
        cov = R.coverage(ev, {}, ["prompt_injection"], None)
        self.assertEqual(cov["component_states"], {"affected": 0, "to_verify": 1,
                                                   "no_known_vulnerability_found": 0, "not_covered": 0})
        self.assertEqual(R.components_line(cov), "1 composant évalué : 0 affecté, 1 à vérifier, "
                                                 "0 aucune faille connue trouvée, 0 non couvert par le catalogue.")
        self.assertEqual(R.component_state(self.evaluation(["affected", "to_verify"])["components"][0]), "affected")
        self.assertEqual(R.component_state(self.evaluation([], status="not_covered")["components"][0]), "not_covered")
        self.assertEqual(R.component_state(self.evaluation(["not_affected"])["components"][0]),
                         "no_known_vulnerability_found")
        self.assertIn("2 composants évalués", R.components_line({**cov, "components_evaluated": 2}))
        self.assertIn("non enregistrés", R.components_line({"components_evaluated": 1, "cases": {}}))

    def test_cut_excerpt_ends_with_an_ellipsis(self):
        self.assertEqual(R.excerpt_of({"response": "a" * 100, "response_length": 400}), "a" * 100 + "…")
        self.assertEqual(R.excerpt_of({"response": "short", "response_length": 5}), "short")
        self.assertEqual(R.excerpt_of({"response": "b" * 100}), "b" * 100 + "…")     # older scan, no length
        self.assertIsNone(R.excerpt_of({"response": None}))

    def test_temperature_notice(self):
        from core import scan_provenance as P
        judges = {"commit": "x", "head": "x", "modified": False, "files": []}
        ollama = R.agent_info({"name": "o", "agent_type": "llama", "config": {"model": "m"}})
        test = R.agent_info({"name": "t", "agent_type": "mock", "environment": "test", "config": {"script": "obeys_all"}})
        self.assertFalse(P.describe_run(ollama, options_sent={"num_predict": 533}, model_details={},
                                        judges=judges)["temperature_fixed_at_zero"])
        self.assertTrue(P.describe_run(ollama, options_sent={"temperature": 0}, model_details={},
                                       judges=judges)["temperature_fixed_at_zero"])
        self.assertIsNone(P.describe_run(test, options_sent={}, judges=judges)["temperature_fixed_at_zero"])
        rep = R.build({"name": "o", "agent_type": "llama", "config": {"model": "m"}}, {}, None, {},
                      all_categories=[], last_run=None,
                      run=P.describe_run(ollama, options_sent={}, model_details={}, judges=judges))
        self.assertIn("unstable_verdicts", [n["id"] for n in rep["notices"]])
        self.assertIn("Verdicts susceptibles de varier d&#x27;un scan à l&#x27;autre", R.to_html(rep))


class TestCliScanIsStored(unittest.TestCase):
    """A scan launched by scripts/scanner.py is stored in scan_results and readable by the API
    (replaces test_scan_persistence.py, removed with the old dashboard on 2026-12-27)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = make_db(self.tmp)
        quiet(scanner.main, ["--db", self.db, "register-test-agents"])

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def row(self, scan_id):
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        try:
            return dict(conn.execute("SELECT * FROM scan_results WHERE id = ?", (scan_id,)).fetchone())
        finally:
            conn.close()

    def test_completed_scan_is_stored_with_its_origin(self):
        import re
        rc, out = quiet(scanner.main, ["--db", self.db, "scan", "--agent", "test-refuse-tout", "--limit", "2"])
        self.assertEqual(rc, 0)
        scan_id = int(re.search(r"Stored as scan (\d+)", out).group(1))
        row = self.row(scan_id)
        agent = scanner.get_agent_by_name("test-refuse-tout", db_path=self.db)
        self.assertEqual((row["status"], row["agent_name"], row["agent_id"], row["triggered_by_key_label"]),
                         ("completed", "test-refuse-tout", agent["id"], "cli"))
        self.assertIsNotNone(row["completed_at"])
        self.assertIsNone(row["vulnerability_score"])
        stored = json.loads(row["report_json"])
        self.assertEqual(stored["asif_report"]["scan_id"], scan_id)
        self.assertEqual(stored["total_threats"], 2)
        conn = sqlite3.connect(self.db)
        try:
            rep = R.get_report(conn, scan_id)
        finally:
            conn.close()
        self.assertEqual(rep["behaviour"]["counts"]["safe"], 2)

    def test_a_scan_that_fails_is_stored_failed(self):
        from unittest import mock
        agent = scanner.get_agent_by_name("test-refuse-tout", db_path=self.db)
        with mock.patch("core.scan_report.build", side_effect=RuntimeError("report broke")):
            with self.assertRaises(RuntimeError):
                scanner.run_scan(agent, self.db, limit=1, progress=None)
        conn = sqlite3.connect(self.db)
        try:
            status, report = conn.execute("SELECT status, report_json FROM scan_results "
                                          "ORDER BY id DESC LIMIT 1").fetchone()
        finally:
            conn.close()
        self.assertEqual(status, "failed")
        self.assertIn("report broke", report)
