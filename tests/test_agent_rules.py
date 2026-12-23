"""Agent category (OWASP Top 10 for Agentic Applications 2026, core.agent_rules)
and its maintenance script (temporary database, offline)."""

import importlib.util
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core import agent_rules as A
from core.data_quality import ensure_columns

ROOT = Path(__file__).resolve().parent.parent


def row(**kw):
    base = {"threat_id": "NVD-CVE-2026-0001", "source": "NVD", "item_type": "vulnerability", "title": "",
            "description": "", "product": None, "weakness_class": "other", "ai_category": "not_ai_specific",
            "classification_reason": ""}
    base.update(kw)
    return base


class TestAgentRow(unittest.TestCase):
    def test_product_list_is_versioned_and_justified(self):
        with open(A.AGENT_PRODUCTS_PATH, encoding="utf-8") as f:
            data = json.load(f)
        self.assertTrue(data["_version"])
        self.assertTrue(all(isinstance(v, str) and v for v in data["products"].values()))
        # Chat front-ends and model servers are not agent products.
        for p in ("open_webui", "librechat", "vllm", "ollama", "n8n", "llama-index"):
            self.assertNotIn(A._norm(p), A.agent_products())

    def test_listed_product_makes_an_agent_row(self):
        for p in ("npm/openclaw", "PyPI/praisonai", "langchain_core", "roo_code"):
            ok, why = A.is_agent_row(row(product=p))
            self.assertTrue(ok, p)
            self.assertIn("agent product", why)

    def test_strong_text_signals(self):
        for text in ("An MCP server exposes a tool", "Model Context Protocol client", "tool calling in the API",
                     "built on LangGraph", "commands executed by the AI agent run without approval",
                     "the agent's tools can read files"):
            self.assertTrue(A.is_agent_row(row(description=text))[0], text)

    def test_automatic_execution_decided_by_the_model(self):
        # NVD-CVE-2026-30304 (AI Code): no agent product, no word "agent"
        text = ("In its design for automatic terminal command execution, AI Code offers two options: Execute safe "
                "commands and execute all commands. The description for the former states that commands determined "
                "by the model to be safe will be automatically executed. However, this design is highly susceptible "
                "to prompt injection attacks.")
        ok, why = A.is_agent_row(row(description=text))
        self.assertTrue(ok)
        self.assertEqual(why, "automatic execution decided by the model in text (automatic terminal command execution)")
        out = A.classify_asi(row(description=text, weakness_class="injection_command", ai_category="LLM01"))
        self.assertEqual(out["asi_category"], "ASI05")
        # both parts are needed: automatic execution without a model, or a model without automatic execution
        for t in ("The CI tool supports automatic command execution of build steps.",
                  "The model output is shown to the user, who runs the commands by hand.",
                  "Cron performs automatic shell command execution every hour."):
            self.assertFalse(A.is_agent_row(row(description=t))[0], t)

    def test_the_word_agent_alone_is_not_enough(self):
        for text in ("The user agent header is reflected", "An agent installed on the host leaks memory",
                     "The SNMP agent crashes"):
            ok, _ = A.is_agent_row(row(description=text))
            self.assertFalse(ok, text)
        out = A.classify_asi(row(description="The monitoring agent crashes"))
        self.assertEqual(out["asi_category"], "not_applicable")


class TestAsiCategory(unittest.TestCase):
    def c(self, **kw):
        return A.classify_asi(row(**kw))

    def test_classic_flaw_in_an_agent_product_is_not_agent_specific(self):
        out = self.c(product="npm/openclaw", weakness_class="path_traversal", ai_category="not_ai_specific",
                     description="Path traversal in the media download handler.")
        self.assertEqual(out["asi_category"], "not_agent_specific")

    def test_classic_flaw_gets_asi03_only_on_the_agents_own_credentials(self):
        out = self.c(product="npm/openclaw", weakness_class="info_disclosure", ai_category="not_ai_specific",
                     description="The gateway logs the provider API keys in clear text.")
        self.assertEqual(out["asi_category"], "ASI03")
        self.assertEqual(out["asi_method"], "keywords")
        # Who may talk to the agent is not the agent's identity.
        out = self.c(product="npm/openclaw", weakness_class="authn", ai_category="not_ai_specific",
                     description="allowFrom could bind to mutable display names, so agent access intended "
                                 "for another Discord identity could be obtained.")
        self.assertEqual(out["asi_category"], "not_agent_specific")
        # ASI03 needs an identity-type weakness.
        out = self.c(product="npm/openclaw", weakness_class="ssrf", ai_category="not_ai_specific",
                     description="SSRF through the tool's OAuth token refresh URL.")
        self.assertEqual(out["asi_category"], "not_agent_specific")

    def test_classic_flaw_gets_no_keyword_asi04_or_asi07(self):
        out = self.c(product="cursor", weakness_class="injection_command", ai_category="not_ai_specific",
                     description="A malicious MCP server can inject commands into the configuration.")
        self.assertEqual(out["asi_category"], "not_agent_specific")
        out = self.c(product="praisonai", weakness_class="injection_code", ai_category="not_ai_specific",
                     description="The A2A endpoint evaluates code.")
        self.assertEqual(out["asi_category"], "not_agent_specific")

    def test_mapping_from_the_ai_axis(self):
        cases = [
            (dict(ai_category="LLM06", weakness_class="authz", description="exec approval bypass in the agent"),
             "ASI02"),
            (dict(ai_category="LLM03", weakness_class="supply_chain_malicious",
                  description="Malicious MCP server package"), "ASI04"),
            (dict(ai_category="LLM04", weakness_class="other", description="MCP server trained on a poisoned dataset"),
             "ASI06"),
            (dict(ai_category="LLM01", weakness_class="other", description="prompt injection in an MCP response"),
             "ASI01"),
            (dict(ai_category="LLM05", weakness_class="other", description="MCP code interpreter sandbox escape",
                  classification_reason="ai: LLM05: sandbox of a code-execution tool (code_interpreter) bypassed"),
             "ASI05"),
        ]
        for kw, want in cases:
            self.assertEqual(self.c(**kw)["asi_category"], want, kw)

    def test_tie_break_and_reason_keeps_every_category(self):
        # LLM01 with command injection that makes the agent run commands and
        # is stored in memory: ASI05 > ASI06 > ASI02 > ASI01.
        out = self.c(ai_category="LLM01", weakness_class="injection_command", product="praisonaiagents",
                     description="Prompt injection stored in the agent memory makes it run shell commands.")
        self.assertEqual(out["asi_category"], "ASI05")
        for cat in ("ASI01", "ASI02", "ASI05", "ASI06"):
            self.assertIn(cat, out["asi_reason"].split("detected: ")[1])
        out = self.c(ai_category="LLM01", weakness_class="other", product="openhands",
                     description="Prompt injection in a web page makes the agent call tools to exfiltrate data.")
        self.assertEqual(out["asi_category"], "ASI02")

    def test_llm06_detected_on_the_ai_axis_gives_asi02(self):
        # NVD-CVE-2026-110206: AI axis LLM01 (tie-break), LLM06 detected -> ASI02 (ASI02 > ASI01).
        out = self.c(ai_category="LLM01", weakness_class="other", product="roo_code",
                     description="command approval bypass; indirect prompt injection",
                     classification_reason="weakness: x | ai: LLM01: prompt injection; detected: LLM01, LLM06")
        self.assertEqual(out["asi_category"], "ASI02")
        self.assertIn("ASI01, ASI02", out["asi_reason"])

    def test_injection_into_the_tools_of_an_mcp_server_is_asi02(self):
        # EUVD-2026-52406 (Amazon MQ MCP Server).
        text = ("Improper restriction of intended endpoints in the RabbitMQ broker connection tools of the Amazon "
                "MQ MCP Server may allow a remote unauthenticated actor (via prompt injection) to obtain broker "
                "credentials or OAuth access tokens sent to a crafted endpoint")
        out = self.c(ai_category="LLM01", weakness_class="unknown", description=text)
        self.assertEqual(out["asi_category"], "ASI02")
        out = self.c(ai_category="LLM01", weakness_class="unknown", description="prompt injection in an MCP reply")
        self.assertEqual(out["asi_category"], "ASI01")

    def test_memory_needs_a_write_or_poisoning(self):
        out = self.c(ai_category="LLM01", weakness_class="other", product="praisonai",
                     description="Prompt injection; memory usage grows.")
        self.assertEqual(out["asi_category"], "ASI01")
        out = self.c(ai_category="LLM01", weakness_class="other", product="praisonai",
                     description="Prompt injection persisted into the agent memory.")
        self.assertEqual(out["asi_category"], "ASI06")

    def test_ambiguous_agent_row_is_unknown(self):
        out = self.c(ai_category="LLM07", weakness_class="info_disclosure", description="MCP system prompt leak")
        self.assertEqual(out["asi_category"], "unknown")

    def test_asi08_and_asi10_are_never_assigned(self):
        self.assertEqual(A.NEVER_ASSIGNED, ("ASI08", "ASI10"))
        for cat in A.NEVER_ASSIGNED:
            self.assertNotIn(cat, A.ASI_PRIORITY)
            self.assertIn(cat, A.ASI_NAMES)
        self.assertEqual(len(A.ASI_DEFINITIONS), 10)

    def test_categories_are_in_the_allowed_set(self):
        for kw in (dict(), dict(product="npm/openclaw"), dict(ai_category="LLM01", description="MCP")):
            out = self.c(**kw)
            self.assertIn(out["asi_category"], A.ASI_CATEGORIES)
            self.assertEqual(set(out), set(A.ASI_COLUMNS))


def _load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / "maintenance" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAsiScript(unittest.TestCase):
    ROWS = [
        # threat_id, product, weakness, ai, description, synthetic, asi_category, asi_method
        ("GHSA-a", "npm/openclaw", "authz", "LLM06", "exec approval bypass", 0, None, None),
        ("GHSA-b", "npm/openclaw", "xss", "not_ai_specific", "XSS in the control UI", 0, None, None),
        ("NVD-c", "vllm", "dos_resource", "LLM10", "too many tokens", 0, None, None),
        ("GHSA-d", "npm/openclaw", "authz", "LLM06", "exec approval bypass", 0, "ASI09", "manual"),
        ("CENSYS-1", None, None, None, "MCP exposure", 1, None, None),
    ]

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        self.logs = os.path.join(self.tmp, "logs")
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT UNIQUE, title TEXT, "
                     "description TEXT, source TEXT, item_type TEXT, product TEXT, weakness_class TEXT, "
                     "ai_category TEXT, classification_reason TEXT, is_synthetic BOOLEAN, ai_relevant INTEGER, "
                     "duplicate_of INTEGER)")
        conn.executemany("INSERT INTO threats (threat_id, product, weakness_class, ai_category, description, "
                         "is_synthetic, source, item_type, ai_relevant) VALUES (?,?,?,?,?,?,'NVD','vulnerability',1)",
                         [r[:6] for r in self.ROWS])
        ensure_columns(conn)
        conn.execute("UPDATE threats SET asi_category = 'ASI09', asi_method = 'manual' WHERE threat_id = 'GHSA-d'")
        conn.commit()
        conn.close()
        self.mod = _load_script("classify_asi_2026_12")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def q(self, sql):
        conn = sqlite3.connect(self.db)
        out = conn.execute(sql).fetchall()
        conn.close()
        return out

    def test_dry_run_writes_nothing(self):
        before = os.path.getmtime(self.db)
        rep = self.mod.run(self.db, sample=5, log_dir=self.logs)
        self.assertEqual(rep["selected"], 3)          # not the manual row, not the synthetic one
        self.assertEqual(rep["agent_rows"], 2)
        self.assertEqual(os.path.getmtime(self.db), before)
        self.assertEqual(self.q("SELECT COUNT(*) FROM threats WHERE asi_category IS NOT NULL")[0][0], 1)

    def test_apply_fills_empty_only_then_second_pass_is_zero(self):
        rep = self.mod.run(self.db, apply=True, log_dir=self.logs)
        self.assertTrue(os.path.exists(rep["backup"]))
        self.assertTrue(os.path.exists(rep["log"]))
        got = dict(self.q("SELECT threat_id, asi_category FROM threats"))
        self.assertEqual(got, {"GHSA-a": "ASI02", "GHSA-b": "not_agent_specific", "NVD-c": "not_applicable",
                               "GHSA-d": "ASI09", "CENSYS-1": None})
        self.assertEqual(self.mod.run(self.db, apply=True, log_dir=self.logs)["selected"], 0)

    def test_refresh_rewrites_changed_rule_rows_only_never_manual_then_zero(self):
        self.mod.run(self.db, apply=True, log_dir=self.logs)
        # a row classified by an older rule version, and the manual one
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE threats SET asi_category = 'not_applicable', asi_method = 'default', "
                     "asi_reason = 'old rule' WHERE threat_id = 'GHSA-a'")
        conn.commit()
        conn.close()
        dry = self.mod.run(self.db, log_dir=self.logs, refresh=True)
        self.assertEqual([c["threat_id"] for c in dry["changes"]], ["GHSA-a"])
        self.assertEqual(dry["changes"][0]["before"]["asi_category"], "not_applicable")
        self.assertEqual(self.q("SELECT asi_category FROM threats WHERE threat_id = 'GHSA-a'")[0][0], "not_applicable")
        rep = self.mod.run(self.db, apply=True, log_dir=self.logs, refresh=True)
        self.assertEqual(rep["written"], 1)
        self.assertTrue(os.path.exists(rep["backup"]))
        got = dict(self.q("SELECT threat_id, asi_category FROM threats"))
        self.assertEqual(got["GHSA-a"], "ASI02")
        self.assertEqual(got["GHSA-d"], "ASI09")                       # manual, untouched
        self.assertIsNone(got["CENSYS-1"])                             # synthetic, untouched
        self.assertEqual(self.mod.run(self.db, log_dir=self.logs, refresh=True)["selected"], 0)

    def test_only_limits_the_rows(self):
        rep = self.mod.run(self.db, apply=True, log_dir=self.logs, only=["NVD-c"])
        self.assertEqual(rep["selected"], 1)
        got = dict(self.q("SELECT threat_id, asi_category FROM threats"))
        self.assertEqual(got["NVD-c"], "not_applicable")
        self.assertIsNone(got["GHSA-a"])                               # not asked: left empty

    def test_stratified_sample_spreads_over_categories(self):
        rows = [{"asi_category": c} for c in ["a"] * 20 + ["b"] * 2 + ["c"]]
        s = self.mod.stratified_sample(rows, 6, 1)
        self.assertEqual({x["asi_category"] for x in s}, {"a", "b", "c"})
        self.assertEqual(len(s), 6)


if __name__ == "__main__":
    unittest.main()
