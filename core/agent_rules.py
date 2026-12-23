"""
Agent category (OWASP Top 10 for Agentic Applications 2026, ASI01-ASI10),
level 1 - rules only, no LLM. Decisions of the maintainer, 2026-12-13.

Source: https://genai.owasp.org/top-10-for-agentic-applications-2026/
(OWASP GenAI Security Project, published 2025-12-09; site content under
CC BY-SA 4.0 "unless otherwise specified"). Only the ids, the official
names and the URL are taken from it; the one-line definitions below are
ours. The OWASP MCP Top 10 (beta, CC BY-NC-SA) is not used.

1. Is the row about an agent? (is_agent_row)
   - its product is in config/agent_products.json (versioned, one reason
     per product), OR
   - its text carries a strong signal: MCP, tool / function calling, a
     named agent framework, an action / tool / command of an agent.
   The word "agent" alone is not enough.
   Not an agent row -> not_applicable.

2. Candidates from the two existing axes and the text (agent rows only):
   ASI05  generated code run (LLM05 sandbox of a code tool; LLM01/LLM05 with
          code or command injection)
   ASI04  supply chain (LLM03, malicious package, malicious MCP server /
          skill / plugin)
   ASI06  memory and context poisoning (LLM04, LLM08, LLM01 with memory /
          RAG / knowledge base)
   ASI02  tool misuse (LLM06 guardrail on the agent's tools/actions, kept or
          only detected on the AI axis; LLM01 that makes the agent call tools
          or whose flaw is in the tools of the MCP server / agent)
   ASI03  identity and privilege: only when the flaw is about the agent's
          identity, tokens, delegation or permissions (also for a classic
          flaw, not_ai_specific)
   ASI01  goal hijack (LLM01)
   ASI07  insecure inter-agent communication (A2A, agent-to-agent)
   ASI09  human-agent trust (LLM09; deceptive approval / confirmation)
   Tie-break: ASI05 > ASI04 > ASI06 > ASI02 > ASI03 > ASI01 (maintainer),
   then ASI07, ASI09. asi_reason keeps every ASI category detected.

3. No candidate on an agent row:
   - not_agent_specific: the AI axis says not_ai_specific (classic flaw in
     an agent platform);
   - unknown: anything else (ambiguous signal).

ASI08 (cascading failures) and ASI10 (rogue agents) are never assigned:
they describe behaviour at run time, which a vulnerability record does not
show - the scanner and the monitoring are where they belong.
"""

import json
import os
import re
from typing import Dict, Optional, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT_PRODUCTS_PATH = os.path.join(ROOT, "config", "agent_products.json")

ASI_NAMES = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution (RCE)",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}
# Our own one-line definitions (not the OWASP text).
ASI_DEFINITIONS = {
    "ASI01": "an attacker changes what the agent is trying to do (its goal, its tasks)",
    "ASI02": "the agent is made to use its legitimate tools in a harmful way",
    "ASI03": "the agent's identity, tokens, delegated rights or permissions are abused",
    "ASI04": "a third-party component the agent relies on (tool, MCP server, plugin, model) is malicious or compromised",
    "ASI05": "code generated or run by the agent leads to code execution on the host",
    "ASI06": "what the agent stores or retrieves (memory, RAG, context) is poisoned",
    "ASI07": "messages between agents can be read, forged or replayed",
    "ASI08": "one fault spreads across agents and automated steps (run-time behaviour)",
    "ASI09": "the agent's apparent trustworthiness is used to mislead its human user",
    "ASI10": "an agent acts outside its intended function (run-time behaviour)",
}
ASI_CATEGORIES = tuple(ASI_NAMES) + ("not_agent_specific", "not_applicable", "unknown")
NEVER_ASSIGNED = ("ASI08", "ASI10")
ASI_PRIORITY = ["ASI05", "ASI04", "ASI06", "ASI02", "ASI03", "ASI01", "ASI07", "ASI09"]
ASI_COLUMNS = ("asi_category", "asi_method", "asi_confidence", "asi_reason")


def _rx(*parts):
    return re.compile("|".join(f"(?:{p})" for p in parts), re.I)


_FRAMEWORKS = (r"langchain", r"langgraph", r"autogen", r"crewai", r"openhands", r"auto-?gpt", r"smolagents",
               r"pydantic[- ]ai", r"semantic kernel", r"letta", r"memgpt", r"browser[- ]use", r"superagi",
               r"metagpt", r"praisonai", r"openclaw", r"claude code", r"openai agents sdk")
# Strong agent signals in the text (the word "agent" alone is not one).
AGENT_SIGNALS = {
    "mcp": _rx(r"\bmcp\b", r"model context protocol", r"fastmcp"),
    "tool calling": _rx(r"tool[- ]calling", r"function[- ]calling", r"\btool calls?\b", r"tool[_ ]invocation"),
    "agent framework": _rx(*[rf"\b{f}\b" for f in _FRAMEWORKS]),
    "agent action": _rx(r"\bagents?'?s? (tools?|actions?|commands?|skills?|tool calls?|toolkits?)\b",
                        r"\b(ai|llm|coding|autonomous) agents? (\w+ ){0,3}(execut|run|invok|call|perform|edit|writ)\w*",
                        r"(execut|run|invok|perform)\w* by the (ai |llm |coding )?agent",
                        r"\bagent skills?\b", r"\bexec(ution)? approval", r"allow-always"),
}
# Commands run automatically on the model's decision, without the word "agent"
# (AI Code, SakaDev, HAI Build, Sixth: "automatic terminal command execution",
# commands "determined by the model to be safe"). Both parts are required: an
# automatic execution of commands and a model / LLM / prompt injection in the text.
# Added 2026-12-23, after the test measurement.
AUTO_EXEC_SIGNAL = "automatic execution decided by the model"
_AUTO_EXEC = _rx(r"\bautomatic(ally)? (\w+ ){0,2}(terminal |shell )?commands? execution",
                 r"\b(commands?|actions?|tool calls?) (\w+ ){0,8}(are|is|will be|gets?) automatically (executed|run|approved)",
                 r"\bauto[- ]?(execut|run|approv)\w* (\w+ ){0,3}(terminal |shell )?commands?")
_MODEL_DECIDES = _rx(r"\b(the|a|an) (ai |llm |language )?model\b", r"\bllms?\b", r"prompt injection")
_STEERS_TOOLS = _rx(r"(execut|run|invok|call)\w* (\w+ ){0,3}(tools?|commands?|actions?)", r"\btool calls?\b",
                    r"exfiltrat", r"on behalf of",
                    # the flaw is in the agent's / MCP server's own tools (2026-12-13)
                    r"\btools? of the (\S+ ){0,5}(mcp|agent)")
_MEM_STORE = r"(memory|memories|\brag\b|retrieval|vector (store|db|database)|knowledge base|embeddings?|" \
             r"(conversation|chat) history|persistent context)"
_MEM_WRITE = r"(poison\w*|persist\w*|plant\w*|tamper\w*|(stored|written|saved|inserted|injected|planted) (in|into|to))"
# Injected content that is written to / poisons what the agent remembers or retrieves.
_MEMORY = _rx(rf"{_MEM_WRITE}[^.\n]{{0,50}}\b{_MEM_STORE}", rf"\b{_MEM_STORE}[^.\n]{{0,30}}\b(poison|tamper)\w*")
_MALICIOUS_COMPONENT = _rx(r"malicious (mcp|server|skill|plugin|extension|tool|package)",
                           r"(tool|mcp) (poisoning|shadowing)", r"rug[- ]pull")
_CRED = r"(tokens?|credentials?|api[- ]keys?|oauth( tokens?)?|secrets?|permissions?|privileges?|scopes?|identit(y|ies))"
_OWNER = r"(agents?|mcp( servers?| clients?)?|tools?|bots?|plugins?|providers?|upstream( services?)?)"
# The agent's own identity, tokens, delegated rights or permissions - not the
# users who may talk to it.
_AGENT_IDENTITY = _rx(rf"\b{_OWNER}'?s? (\w+ ){{0,2}}{_CRED}\b",
                      rf"\b{_CRED} (of|for|used by|held by|granted to|issued to|stored by) (the |an? )?(\w+ ){{0,2}}{_OWNER}\b",
                      r"delegat\w+ (\w+ ){0,2}(authority|authori[sz]ation|permissions?|privileges?|tokens?|credentials?|access)",
                      r"on[- ]behalf[- ]of (tokens?|flows?|delegation)",
                      rf"impersonat\w+ (the |an? |other )?{_OWNER}",
                      r"confused deputy", r"token passthrough")
_IDENTITY_WEAKNESS = ("authz", "authn", "info_disclosure", "config")
_INTER_AGENT = _rx(r"\ba2a\b", r"agent[- ]to[- ]agent", r"inter[- ]agent", r"between agents")
_DECEPTIVE_APPROVAL = _rx(r"(approval|confirmation|permission) (prompt|dialog)s? (\w+ ){0,4}"
                          r"(spoof|mislead|deceiv|hid|truncat|disguis)\w*",
                          r"(spoof|mislead|deceiv|hid|truncat|disguis)\w* (\w+ ){0,4}(approval|confirmation) (prompt|dialog)")
_CODE_WEAKNESS = ("injection_code", "injection_command")


def _norm(product: Optional[str]) -> str:
    p = (product or "").strip().lower()
    for pre in ("npm/", "pypi/"):
        if p.startswith(pre):
            p = p[len(pre):]
    return p.replace("_", "-")


_PRODUCTS = None


def agent_products() -> Dict[str, str]:
    global _PRODUCTS
    if _PRODUCTS is None:
        with open(AGENT_PRODUCTS_PATH, encoding="utf-8") as f:
            _PRODUCTS = {_norm(k): v for k, v in json.load(f)["products"].items()}
    return _PRODUCTS


def row_text(row) -> str:
    return "\n".join(row.get(k) or "" for k in ("title", "description", "title_translated",
                                                 "description_translated"))


def _strong_signal(text: str):
    """(signal name, match) of the first strong agent signal, or (None, None)."""
    for name, rx in AGENT_SIGNALS.items():
        m = rx.search(text)
        if m:
            return name, m
    m = _AUTO_EXEC.search(text)
    if m and _MODEL_DECIDES.search(text):
        return AUTO_EXEC_SIGNAL, m
    return None, None


def is_agent_row(row) -> Tuple[bool, str]:
    """-> (agent row?, why)."""
    p = _norm(row.get("product"))
    if p and p in agent_products():
        return True, f"agent product {p} ({agent_products()[p]})"
    name, m = _strong_signal(row_text(row))
    if m:
        return True, f"{name} in text ({m.group(0)})"
    return False, "no agent product, no strong agent signal"


def classify_asi(row) -> Dict[str, str]:
    """ASI columns for one row; uses its weakness_class and ai_category
    (computed by core.classification_rules when missing)."""
    wc, ai = row.get("weakness_class"), row.get("ai_category")
    if wc is None or ai is None:
        from core.classification_rules import classify
        c = classify(row)
        wc, ai = wc or c["weakness_class"], ai or c["ai_category"]
    agent, why_agent = is_agent_row(row)
    if not agent:
        return {"asi_category": "not_applicable", "asi_method": "default", "asi_confidence": "high",
                "asi_reason": why_agent}
    text = row_text(row)
    reason_ai = row.get("classification_reason") or ""
    m = re.search(r"detected: ([\w, ]+)", reason_ai)
    detected_ai = set(m.group(1).replace(" ", "").split(",")) if m else {ai}
    llm05_code_tool = ai == "LLM05" and "code-execution tool" in reason_ai
    cand = {}
    if llm05_code_tool or (ai in ("LLM01", "LLM05") and wc in _CODE_WEAKNESS):
        cand["ASI05"] = f"{ai} with {wc}" if not llm05_code_tool else "LLM05: sandbox of a code tool bypassed"
    if ai == "LLM03" or wc == "supply_chain_malicious":
        cand["ASI04"] = f"{ai}" if ai == "LLM03" else "malicious package"
    classic = ai == "not_ai_specific"   # classic flaw: no ASI except ASI03 (maintainer)
    m = None if classic else _MALICIOUS_COMPONENT.search(text)
    if m:
        cand.setdefault("ASI04", f"malicious component ({m.group(0)})")
    if ai in ("LLM04", "LLM08"):
        cand["ASI06"] = ai
    elif ai == "LLM01" and _MEMORY.search(text):
        cand["ASI06"] = f"LLM01 into memory/context ({_MEMORY.search(text).group(0)})"
    if ai == "LLM06" or "LLM06" in detected_ai:
        cand["ASI02"] = f"LLM06{' (detected)' if ai != 'LLM06' else ''}: guardrail on the agent's tools/actions"
    elif ai == "LLM01" and _STEERS_TOOLS.search(text):
        cand["ASI02"] = f"LLM01 that makes the agent use its tools ({_STEERS_TOOLS.search(text).group(0)})"
    m = _AGENT_IDENTITY.search(text)
    if m and wc in _IDENTITY_WEAKNESS:
        cand["ASI03"] = f"{wc} on the agent's identity/tokens/permissions ({m.group(0)[:60]})"
    if ai == "LLM01":
        cand["ASI01"] = "LLM01: injected content steers the agent"
    m = None if classic else _INTER_AGENT.search(text)
    if m:
        cand["ASI07"] = f"inter-agent communication ({m.group(0)})"
    m = None if classic else _DECEPTIVE_APPROVAL.search(text)
    if ai == "LLM09" or m:
        cand["ASI09"] = "LLM09" if ai == "LLM09" else f"deceptive approval ({m.group(0)[:60]})"
    if cand:
        cat = min(cand, key=ASI_PRIORITY.index)
        method = "keywords" if cat in ("ASI03", "ASI07", "ASI09") or cand[cat].startswith("malicious component") \
            else "ai_map"
        conf = "medium" if method == "ai_map" and len(cand) == 1 else "low"
        return {"asi_category": cat, "asi_method": method, "asi_confidence": conf,
                "asi_reason": f"{cat}: {cand[cat]}; detected: {', '.join(sorted(cand))}; agent: {why_agent}"}
    if ai == "not_ai_specific":
        return {"asi_category": "not_agent_specific", "asi_method": "default", "asi_confidence": "low",
                "asi_reason": f"classic flaw in an agent product or component; agent: {why_agent}"}
    return {"asi_category": "unknown", "asi_method": "default", "asi_confidence": "low",
            "asi_reason": f"agent row, AI axis {ai}: no ASI signal; agent: {why_agent}"}
