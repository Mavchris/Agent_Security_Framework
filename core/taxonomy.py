"""
Reference of the three classification axes (Vague D1 part 5, page Trois axes):
for each axis the standard it follows, its official names and the link to it.
Static: read from the code and from config/cwe_weakness_map.json, never from the
database. The definitions shown on the page are our own short wording (French,
in the front); the official names here are those of the standards.

- weakness_class: our weakness families, each made of MITRE CWE entries
  (config/cwe_weakness_map.json gives the CWE -> family table and the CWE names).
- ai_category: OWASP Top 10 for LLM Applications 2025, plus adversarial_ml
  (attacks on the model itself, MITRE ATLAS), which is not an OWASP id.
- asi_category: OWASP Top 10 for Agentic Applications 2026 (core.agent_rules).
"""

from collections import defaultdict

from core.agent_rules import ASI_NAMES
from core.classification_rules import CWE_MAP_PATH, _load
from core.data_quality import AI_CATEGORIES, WEAKNESS_CLASSES

CWE_URL = "https://cwe.mitre.org/data/definitions/{n}.html"

LLM_NAMES = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}
# MITRE ATLAS term; not an OWASP LLM id (the page says so, in French)
ADVERSARIAL_ML_NAME = "Adversarial machine learning"

STANDARDS = {
    "weakness": {"name": "MITRE CWE (Common Weakness Enumeration)", "url": "https://cwe.mitre.org/",
                 "license": "CWE terms of use, (c) The MITRE Corporation",
                 "note": "the families are ours; each one groups CWE entries (config/cwe_weakness_map.json)"},
    "ai": {"name": "OWASP Top 10 for LLM Applications 2025", "url": "https://genai.owasp.org/llm-top-10/",
           "license": "CC BY-SA 4.0 (OWASP GenAI Security Project)",
           "extra": {"name": "MITRE ATLAS", "url": "https://atlas.mitre.org/", "license": "Apache 2.0"}},
    "asi": {"name": "OWASP Top 10 for Agentic Applications 2026",
            "url": "https://genai.owasp.org/top-10-for-agentic-applications-2026/",
            "license": "CC BY-SA 4.0 (OWASP GenAI Security Project)"},
}


def _cwe_number(cwe_id: str) -> str:
    return cwe_id.split("-", 1)[1]


def weakness_cwes() -> dict:
    """family -> its CWE entries [{id, name, url, generic}], specific ones first, then by number."""
    out = defaultdict(list)
    for cwe_id, e in _load(CWE_MAP_PATH)["map"].items():
        out[e["class"]].append({"id": cwe_id, "name": e.get("name") or "", "url": CWE_URL.format(n=_cwe_number(cwe_id)),
                                "generic": bool(e.get("generic"))})
    for v in out.values():
        v.sort(key=lambda c: (c["generic"], int(_cwe_number(c["id"])) if _cwe_number(c["id"]).isdigit() else 0))
    return dict(out)


def axis_reference() -> dict:
    cwes = weakness_cwes()
    return {
        "weakness": {"standard": STANDARDS["weakness"],
                     "categories": [{"id": c, "cwes": cwes.get(c, [])} for c in WEAKNESS_CLASSES]},
        "ai": {"standard": STANDARDS["ai"],
               "categories": [{"id": c, "name": LLM_NAMES.get(c) or (ADVERSARIAL_ML_NAME if c == "adversarial_ml" else None),
                               "url": STANDARDS["ai"]["extra"]["url"] if c == "adversarial_ml"
                               else (STANDARDS["ai"]["url"] if c in LLM_NAMES else None)}
                              for c in AI_CATEGORIES]},
        "asi": {"standard": STANDARDS["asi"],
                "categories": [{"id": c, "name": n, "url": STANDARDS["asi"]["url"]} for c, n in ASI_NAMES.items()]},
    }
