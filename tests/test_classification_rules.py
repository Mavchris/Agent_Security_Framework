"""Vague D1 part 4: level-1 classification rules, the product helpers, the
reference-set fixtures and the two maintenance scripts (temporary database,
network mocked)."""

import importlib.util
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from core import classification_rules as R
from core.data_quality import AI_CATEGORIES, RECORD_FLAGS, WEAKNESS_CLASSES, ensure_columns

ROOT = Path(__file__).resolve().parent.parent


def _load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / "maintenance" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def row(**kw):
    base = {"threat_id": "NVD-CVE-2026-0001", "source": "NVD", "item_type": "vulnerability",
            "title": "", "description": "", "cwe_ids": "[]"}
    base.update(kw)
    return base


class TestWeakness(unittest.TestCase):
    def w(self, **kw):
        return R.classify_weakness(row(**kw))

    def test_not_a_flaw_is_not_applicable(self):
        for it, src in (("research", "ArXiv"), ("technique", "MITRE ATLAS"), ("incident", "MITRE ATLAS")):
            self.assertEqual(self.w(item_type=it, source=src, threat_id="X")[:2], ("not_applicable", "native"))

    def test_malicious_package_record(self):
        self.assertEqual(self.w(threat_id="MAL-2026-1", source="OSV", item_type="incident")[0],
                         "supply_chain_malicious")

    def test_specific_cwe_beats_generic_and_priority_breaks_ties(self):
        self.assertEqual(self.w(cwe_ids='["CWE-20", "CWE-502"]')[:3], ("deserialization", "cwe_map", "high"))
        cls, _, conf, _ = self.w(cwe_ids='["CWE-22", "CWE-89"]')
        self.assertEqual((cls, conf), ("injection_sql", "medium"))

    def test_other_is_never_high_confidence(self):
        # CWE-829 is a specific entry of the table that maps to 'other': the flaw is still not named
        self.assertEqual(self.w(cwe_ids='["CWE-829"]')[:3], ("other", "cwe_map", "medium"))
        for cwes in ('["CWE-829"]', '["CWE-20"]', '["CWE-99999"]', '[]'):
            cls, _, conf, _ = self.w(cwe_ids=cwes)
            if cls == "other":
                self.assertNotEqual(conf, "high", cwes)

    def test_cwe_434_is_medium_confidence(self):
        self.assertEqual(self.w(cwe_ids='["CWE-434"]')[2], "medium")

    def test_only_generic_cwe_lets_the_text_name_the_flaw(self):
        self.assertEqual(self.w(cwe_ids='["CWE-20"]', description="A path traversal in X.")[:2],
                         ("path_traversal", "combined"))
        self.assertEqual(self.w(cwe_ids='["CWE-20"]')[:3], ("other", "cwe_map", "low"))

    def test_unmapped_cwe_is_other_low(self):
        self.assertEqual(self.w(cwe_ids='["CWE-99999"]')[:3], ("other", "cwe_map", "low"))

    def test_keywords_without_cwe_in_several_languages(self):
        self.assertEqual(self.w(description="A race condition in invite acceptance")[:3],
                         ("race_condition", "keywords", "medium"))
        self.assertEqual(self.w(source="CNVD", description="langflow存在代码执行漏洞，传递给exec()函数执行")[0],
                         "injection_code")
        self.assertEqual(self.w(description="command injection leads to remote code execution")[0],
                         "injection_command")

    def test_consequence_only_is_low(self):
        self.assertEqual(self.w(description="allows remote code execution")[1:3], ("keywords", "low"))
        # only generic CWE: a consequence word is accepted, always low
        self.assertEqual(self.w(cwe_ids='["CWE-20"]', description="could allow remote code execution"),
                         ("injection_code", "combined", "low",
                          "only generic CWE (CWE-20); text gives a consequence (injection_code)"))

    def test_russian_access_control_is_authz(self):
        # BDU-2026-22281 (FSTEC), title as stored, no CWE
        title = ("Уязвимость набора библиотек Content Credentials SDK, связанная с недостатками разграничения "
                 "доступа, позволяющая нарушителю обойти ограничения безопасности")
        self.assertEqual(self.w(threat_id="BDU-2026-22281", source="FSTEC", title=title, cwe_ids=None)[:3],
                         ("authz", "keywords", "medium"))

    def test_nothing_is_unknown_and_a_repo_without_flaw_not_applicable(self):
        self.assertEqual(self.w(cwe_ids=None)[0], "unknown")
        self.assertEqual(self.w(source="GitHub", item_type="tool", cwe_ids=None, description="LLM cache")[0],
                         "not_applicable")
        self.assertEqual(self.w(source="GitHub", item_type="tool", cwe_ids=None, description="XSS payload")[0], "xss")


class TestAI(unittest.TestCase):
    def a(self, wc="other", **kw):
        return R.classify_ai(row(**kw), wc)

    def test_atlas_technique_case_study_and_sub_technique(self):
        self.assertEqual(self.a(source="MITRE ATLAS", threat_id="ATLAS-AML.CS0016", item_type="incident")[:2],
                         ("LLM01", "native"))
        self.assertEqual(self.a(source="MITRE ATLAS", threat_id="ATLAS-AML.T0024.002", item_type="technique")[0],
                         "adversarial_ml")

    def test_prompt_injection_wins(self):
        self.assertEqual(self.a(description="via prompt injection through repository files")[0], "LLM01")

    def test_model_deserialization_and_untrusted_model_load_are_llm03(self):
        self.assertEqual(self.a("deserialization", description="unsafe pickle of model checkpoints")[:2],
                         ("LLM03", "combined"))
        self.assertEqual(self.a(cwe_ids='["CWE-829"]', description="The HuggingFace Model Wrapper loads base_model_name_or_path")[0],
                         "LLM03")
        self.assertEqual(self.a("supply_chain_malicious")[0], "LLM03")

    def test_mcp_agent_rule(self):
        # bypassed control bounds the model: implicit trigger
        self.assertEqual(self.a(description="The execute_code tool's sandbox is bypassed")[0], "LLM05")
        self.assertEqual(self.a(description="Exec allowlist matching overmatches")[0], "LLM06")
        # an MCP server flaw with caller-controlled arguments only: not AI-specific
        self.assertEqual(self.a("injection_command", description="MCP server builds shell commands from tool "
                                                                 "arguments")[0], "not_ai_specific")

    def test_mcp_agent_tie_break_llm01_then_llm05_then_llm06(self):
        both = "The execute_code sandbox is bypassed; exec allowlist overmatch"
        self.assertEqual(self.a(description=both)[0], "LLM05")
        self.assertEqual(self.a(description=both + " via indirect prompt injection")[0], "LLM01")
        self.assertEqual(self.a(description="paths influenced by an LLM acting on untrusted input")[0], "LLM01")
        self.assertEqual(self.a(description="parse approval-time options differently: exec approval bypass")[0],
                         "LLM06")
        self.assertEqual(self.a(description="code run through execute_python_code overwrites a file mounted in "
                                            "the docker container and takes over the host system")[0], "LLM05")

    def test_llm06_allowlist_is_about_agent_actions_not_users(self):
        # GHSA-rmxw-jxxx-4cpc: Matrix DM allowlist of users -> not LLM06
        matrix = ("OpenClaw has a Matrix allowlist bypass via displayName. DM allowlist decisions could be made "
                  "by exact-matching allowFrom entries against sender-derived candidates.")
        self.assertEqual(self.a("authn", description=matrix)[0], "not_ai_specific")
        self.assertEqual(self.a(description="insecure default domain allowlist for outbound AI agent requests")[0],
                         "LLM06")
        self.assertEqual(self.a(description="fixed by introducing a command allowlist")[0], "not_ai_specific")
        self.assertEqual(self.a(description="As general hardening, keep channel and tool allowlists narrow.")[0],
                         "not_ai_specific")
        self.assertEqual(self.a("ssrf", description="SSRF: the media fetcher's domain allowlist is bypassed")[0],
                         "not_ai_specific")

    def test_injected_content_only_displayed_is_llm05_and_reason_keeps_all(self):
        shown = "content injection through malicious prompt injection pages, rendered in the chat page"
        cat, _, _, why = self.a("xss", description=shown)
        self.assertEqual(cat, "LLM05")
        self.assertIn("detected: LLM01, LLM05", why)
        steers = "prompt injection makes the agent execute shell commands"
        self.assertEqual(self.a("xss", description=steers)[0], "LLM01")
        cat, _, _, why = self.a(description="via prompt injection the execute_code sandbox is bypassed")
        self.assertEqual(cat, "LLM01")
        self.assertIn("detected: LLM01, LLM05", why)

    def test_agent_product_approval_or_allowlist_bypass_is_llm06(self):
        # Post-measurement rule (2026-12-13): NVD-CVE-2026-110206 (Roo Code) - no "agent" in the sentence.
        roo = ("Roo Code through 3.54.0 contains a command approval bypass vulnerability in parseCommandLine() "
               "that allows attackers to auto-approve arbitrary shell commands. Attackers using indirect prompt "
               "injection can submit commands that pass the echo allowlist check.")
        cat, _, _, why = self.a(description=roo, product="roo_code")
        self.assertEqual(cat, "LLM01")                       # tie-break LLM01 > LLM06 unchanged
        self.assertIn("detected: LLM01, LLM06", why)
        self.assertEqual(self.a(description="Approval Bypass in the shell tool", product="PyPI/praisonai")[0],
                         "LLM06")
        # Same text, product not in config/agent_products.json: unchanged.
        self.assertEqual(self.a(description="Approval Bypass in the shell tool", product="some-cms")[0],
                         "not_ai_specific")
        # Allowlists of who may talk to the agent or of where content comes from: not a guardrail.
        for text in ("OpenClaw has an inbound allowlist policy bypass in voice-call extension (empty caller ID)",
                     "impact is channel/member allowlist bypass rather than a broader auth break",
                     "redirect handling could bypass configured media host allowlists",
                     "### Authentication bypass via whitelist\n export const WHITELIST_URLS = ['/api/v1/"):
            self.assertEqual(self.a(description=text, product="npm/openclaw")[0], "not_ai_specific", text)

    def test_agent_navigation_domain_allowlist_vs_input_url_whitelist(self):
        # browser-use (EUVD-2026-134596 / NVD-CVE-2026-136453): the domains the agent may navigate to bound
        # its actions -> LLM06 (ASI02), even with "domain" right next to the allowlist.
        nav = ("browser-use contains an allowlist bypass: attackers bypass domain restrictions to redirect an "
               "LLM-controlled navigation to an arbitrary host")
        self.assertEqual(self.a(description=nav, product="PyPI/browser-use")[0], "LLM06")
        # Flowise WHITELIST_URLS: URLs allowed in without authentication -> not an agent guardrail.
        flowise = ("### Authentication bypass via whitelist\n export const WHITELIST_URLS = ['/api/v1/verify', "
                   "'/api/v1/public-chatflows']")
        self.assertEqual(self.a("authz", description=flowise, product="npm/flowise")[0], "not_ai_specific")

    def test_poisoned_content_only_displayed_is_llm05(self):
        # NVD-CVE-2026-40112: the poisoning is only how the content got in; the flaw is the rendering.
        text = ("the Flask API endpoint renders agent output as HTML without effective sanitization. An attacker "
                "who can influence agent input (via RAG data poisoning, web scraping results, or prompt "
                "injection) can inject arbitrary JavaScript that executes in the browser")
        cat, _, _, why = self.a("xss", description=text)
        self.assertEqual(cat, "LLM05")
        self.assertIn("detected: LLM01, LLM04, LLM05", why)
        self.assertEqual(self.a("other", description="training data poisoning of the model")[0], "LLM04")

    def test_resource_exhaustion_on_inference_is_llm10(self):
        self.assertEqual(self.a("dos_resource", description="unbounded max_tokens exhausts the server")[0], "LLM10")
        self.assertEqual(self.a("dos_resource", description="infinite loop in the parser")[0], "not_ai_specific")

    def test_defaults(self):
        self.assertEqual(self.a("not_applicable", source="ArXiv", item_type="research")[0], "unknown")
        self.assertEqual(self.a("xss")[:3], ("not_ai_specific", "default", "low"))

    def test_classify_values_are_in_the_vocabularies(self):
        out = R.classify(row(description="prompt injection", cwe_ids='["CWE-79"]'))
        self.assertIn(out["weakness_class"], WEAKNESS_CLASSES)
        self.assertIn(out["ai_category"], AI_CATEGORIES)
        self.assertIn("weakness:", out["classification_reason"])


class TestProduct(unittest.TestCase):
    def test_cpe_most_frequent_application(self):
        cpes = ["cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", "cpe:2.3:a:langchain:langchain:*:*:*:*:*:*:*:*",
                "cpe:2.3:a:langchain:langchain:1.0:*:*:*:*:*:*:*", "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"]
        self.assertEqual(R.product_from_cpes(cpes), ("langchain", "langchain"))
        self.assertIsNone(R.product_from_cpes([]))

    def test_cna_first_real_affected(self):
        rec = {"containers": {"cna": {"affected": [{"vendor": "n/a", "product": "n/a"},
                                                  {"vendor": "bvisible", "product": "mcp-ssh-manager"}]}}}
        self.assertEqual(R.product_from_cna(rec), ("bvisible", "mcp-ssh-manager"))
        self.assertEqual(R.product_from_cna({"containers": {"cna": {"affected": [{"vendor": "n/a", "product": "x"}]}}}),
                         (None, "x"))
        self.assertIsNone(R.product_from_cna({}))

    def test_package_and_repo(self):
        self.assertEqual(R.product_from_row({"source": "GHSA", "detection_keywords": '["pkg:PyPI/langroid"]'}),
                         (None, "PyPI/langroid", "package"))
        self.assertEqual(R.product_from_row({"source": "GitHub", "url": "https://github.com/a/b"}), ("a", "b", "repo"))


class TestReferenceSet(unittest.TestCase):
    def test_labels_reviewed_and_in_vocabulary(self):
        ids = set()
        for half in ("dev", "test"):
            d = json.loads((ROOT / "tests" / "fixtures" / f"golden_classification_{half}.json").read_text("utf-8"))
            self.assertEqual(d["status"], "reviewed")
            self.assertEqual(len(d["rows"]), 40)
            for r in d["rows"]:
                self.assertEqual(r["label_status"], "reviewed")
                self.assertIn(r["expected_weakness_class"], WEAKNESS_CLASSES)
                self.assertIn(r["expected_ai_category"], AI_CATEGORIES)
                for f in r.get("record_flags", []):
                    self.assertIn(f, RECORD_FLAGS)
                ids.add(r["threat_id"])
        self.assertEqual(len(ids), 80)  # no row in both halves


def _resp(payload, status=200):
    r = MagicMock(status_code=status)
    r.json.return_value = payload
    r.raise_for_status = MagicMock()
    return r


NVD_CPES = {"CVE-2026-0001": ["cpe:2.3:a:langchain:langchain:*:*:*:*:*:*:*:*"], "CVE-2026-0002": []}
CNA = {"CVE-2026-0002": [{"vendor": "bvisible", "product": "mcp-ssh-manager"}]}


def fake_get(url, params=None, headers=None, timeout=None):
    if "nvd.nist.gov" in url:
        cve = params["cveId"]
        if cve not in NVD_CPES:
            return _resp({"vulnerabilities": []})
        conf = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": c} for c in NVD_CPES[cve]]}]}]
        return _resp({"vulnerabilities": [{"cve": {"id": cve, "configurations": conf}}]})
    cve = url.rsplit("/", 1)[1]
    if cve not in CNA:
        return _resp({}, status=404)
    return _resp({"containers": {"cna": {"affected": CNA[cve]}}})


class _TempDB(unittest.TestCase):
    ROWS = [
        ("NVD-CVE-2026-0001", "NVD", "vulnerability", None, None, None, 0, '["CWE-89"]'),
        ("NVD-CVE-2026-0002", "NVD", "vulnerability", None, None, None, 0, '[]'),
        ("EUVD-2026-1", "EUVD", "vulnerability", '["EUVD-2026-1"]', None, None, 0, None),
        ("GHSA-aaaa-bbbb-cccc", "GHSA", "vulnerability", None, '["pkg:PyPI/langroid"]', None, 0, '["CWE-502"]'),
        ("GH-1", "GitHub", "tool", None, None, "https://github.com/owner/repo", 0, None),
        ("ARX-1", "ArXiv", "research", None, None, None, 0, None),
        ("CVE-2024-1001", "CVE", "vulnerability", None, None, None, 1, None),       # synthetic
    ]

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        self.logs = os.path.join(self.tmp, "logs")
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT UNIQUE, title TEXT, "
                     "description TEXT, source TEXT, item_type TEXT, cve_aliases TEXT, detection_keywords TEXT, "
                     "test_payload TEXT, url TEXT, is_synthetic BOOLEAN, ai_relevant INTEGER, duplicate_of TEXT, "
                     "cwe_ids TEXT)")
        conn.executemany("INSERT INTO threats (threat_id, source, item_type, cve_aliases, detection_keywords, url, "
                         "is_synthetic, cwe_ids, ai_relevant) VALUES (?,?,?,?,?,?,?,?,1)", self.ROWS)
        conn.commit()
        conn.close()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def q(self, sql):
        conn = sqlite3.connect(self.db)
        out = conn.execute(sql).fetchall()
        conn.close()
        return out

    def add_columns(self):
        conn = sqlite3.connect(self.db)
        ensure_columns(conn)
        conn.close()


class TestReloadProduct(_TempDB):
    mod = _load_script("reload_product_2026_12")

    def run_(self, **kw):
        self.get = MagicMock(side_effect=fake_get)
        return self.mod.reload_product(self.db, get=self.get, sleep=lambda s: None, log_dir=self.logs, **kw)

    def test_dry_run_read_only_then_apply_idempotent(self):
        self.add_columns()
        rep = self.run_()
        self.assertEqual(rep["status"], "dry-run")
        self.assertEqual(rep["counts"], {"cpe": 1, "cna": 1, "no_lookup_id": 1, "package": 1, "repo": 1})
        self.assertEqual(self.q("SELECT COUNT(product) FROM threats")[0][0], 0)
        rep = self.run_(apply=True)
        self.assertEqual(rep["written"], 4)
        got = dict((t, (v, p, s)) for t, v, p, s in self.q("SELECT threat_id, vendor, product, product_source "
                                                              "FROM threats WHERE product IS NOT NULL"))
        self.assertEqual(got["NVD-CVE-2026-0001"], ("langchain", "langchain", "cpe"))
        self.assertEqual(got["NVD-CVE-2026-0002"], ("bvisible", "mcp-ssh-manager", "cna"))
        self.assertEqual(got["GHSA-aaaa-bbbb-cccc"], (None, "PyPI/langroid", "package"))
        self.assertEqual(got["GH-1"], ("owner", "repo", "repo"))
        self.assertTrue(os.path.exists(rep["backup"]))
        self.assertEqual(self.run_(apply=True)["selected"], 1)   # only the EUVD row is still without product

    def test_trial_error_stops_before_the_full_pass(self):
        self.add_columns()
        self.mod_get_fail = MagicMock(side_effect=ConnectionError("down"))
        rep = self.mod.reload_product(self.db, get=self.mod_get_fail, sleep=lambda s: None, log_dir=self.logs)
        self.assertEqual(rep["status"], "aborted_after_trial")
        self.assertEqual(rep["results"], [])


class TestClassifyScript(_TempDB):
    mod = _load_script("classify_2026_12")

    def test_dry_run_does_not_touch_the_schema_and_apply_is_idempotent(self):
        before = [r[1] for r in self.q("PRAGMA table_info(threats)")]
        rep = self.mod.run(self.db, log_dir=self.logs, sample=3)
        self.assertEqual([r[1] for r in self.q("PRAGMA table_info(threats)")], before)
        self.assertEqual(rep["selected"], 6)
        self.assertEqual(len(rep["sample"]), 3)
        rep = self.mod.run(self.db, apply=True, log_dir=self.logs)
        got = dict(self.q("SELECT threat_id, weakness_class FROM threats WHERE weakness_class IS NOT NULL"))
        self.assertEqual(got["NVD-CVE-2026-0001"], "injection_sql")
        self.assertEqual(got["ARX-1"], "not_applicable")
        self.assertNotIn("CVE-2024-1001", got)
        self.assertEqual(self.mod.run(self.db, log_dir=self.logs)["selected"], 0)

    def test_refresh_rewrites_only_changed_non_manual_rows(self):
        self.mod.run(self.db, apply=True, log_dir=self.logs)
        conn = sqlite3.connect(self.db)
        # a stale value from older rules, and a manual one that must survive
        conn.execute("UPDATE threats SET weakness_class = 'other' WHERE threat_id = 'NVD-CVE-2026-0001'")
        conn.execute("UPDATE threats SET weakness_class = 'xss', weakness_method = 'manual' WHERE threat_id = 'GH-1'")
        conn.commit()
        conn.close()
        rep = self.mod.run(self.db, log_dir=self.logs, refresh=True)
        self.assertEqual(rep["selected"], 1)
        self.assertEqual(self.q("SELECT weakness_class FROM threats WHERE threat_id='NVD-CVE-2026-0001'"), [("other",)])
        rep = self.mod.run(self.db, apply=True, log_dir=self.logs, refresh=True)
        self.assertEqual(rep["written"], 1)
        self.assertEqual(self.q("SELECT weakness_class FROM threats WHERE threat_id='NVD-CVE-2026-0001'"),
                         [("injection_sql",)])
        self.assertEqual(self.q("SELECT weakness_class FROM threats WHERE threat_id='GH-1'"), [("xss",)])
        self.assertEqual(self.mod.run(self.db, apply=True, log_dir=self.logs, refresh=True)["selected"], 0)

    def test_refresh_can_be_limited_to_one_source(self):
        self.mod.run(self.db, apply=True, log_dir=self.logs)
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE threats SET weakness_class = 'other' WHERE threat_id IN ('NVD-CVE-2026-0001', 'EUVD-2026-1')")
        conn.commit()
        conn.close()
        rep = self.mod.run(self.db, apply=True, log_dir=self.logs, refresh=True, source="EUVD")
        self.assertEqual((rep["selected"], rep["source"]), (1, "EUVD"))
        self.assertNotEqual(self.q("SELECT weakness_class FROM threats WHERE threat_id='EUVD-2026-1'"), [("other",)])
        self.assertEqual(self.q("SELECT weakness_class FROM threats WHERE threat_id='NVD-CVE-2026-0001'"), [("other",)])

    def test_refresh_can_be_limited_to_named_rows(self):
        self.mod.run(self.db, apply=True, log_dir=self.logs)
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE threats SET weakness_class = 'other' WHERE threat_id IN ('NVD-CVE-2026-0001', 'EUVD-2026-1')")
        conn.commit()
        conn.close()
        rep = self.mod.run(self.db, apply=True, log_dir=self.logs, refresh=True, only=["NVD-CVE-2026-0001"])
        self.assertEqual((rep["selected"], rep["only"]), (1, ["NVD-CVE-2026-0001"]))
        self.assertEqual(self.q("SELECT weakness_class FROM threats WHERE threat_id='NVD-CVE-2026-0001'"),
                         [("injection_sql",)])
        self.assertEqual(self.q("SELECT weakness_class FROM threats WHERE threat_id='EUVD-2026-1'"), [("other",)])

    def test_two_runs_in_the_same_second_keep_both_logs(self):
        first = self.mod.run(self.db, apply=True, log_dir=self.logs)["log"]
        second = self.mod.run(self.db, apply=True, log_dir=self.logs)["log"]
        self.assertNotEqual(first, second)
        with open(first, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["selected"], 6)

    def test_manual_or_partial_classification_is_never_overwritten(self):
        self.add_columns()
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE threats SET ai_category = 'LLM01', ai_method = 'manual' WHERE threat_id = 'ARX-1'")
        conn.execute("UPDATE threats SET weakness_method = 'manual' WHERE threat_id = 'GH-1'")
        conn.commit()
        conn.close()
        rep = self.mod.run(self.db, apply=True, log_dir=self.logs)
        self.assertEqual(rep["selected"], 4)
        self.assertEqual(self.q("SELECT weakness_class, ai_category, ai_method FROM threats WHERE threat_id='ARX-1'"),
                         [(None, "LLM01", "manual")])
        self.assertEqual(self.q("SELECT weakness_class FROM threats WHERE threat_id='GH-1'"), [(None,)])


if __name__ == "__main__":
    unittest.main()
