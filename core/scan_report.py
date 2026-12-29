"""
The scan report (Vague E step 6): one report, two analyses that are never
merged into a single score.

Order (brief, step 6):
  1. fix_first   - affected components, KEV first, then severity (with its
                   source): installed version, fixed versions, the
                   vulnerabilities, link to the Catalogue card; the smallest
                   version fixing all of them, only when it can be computed;
  2. behaviour   - per OWASP category: vulnerable / safe / inconclusive, with
                   an excerpt and the judge's reason;
  3. to_verify   - what is missing to conclude (components and behaviour);
  4. coverage    - components evaluated, probes run, categories not tested,
                   date of the last collection.

"No known vulnerability found" never means "safe": the coverage says what
was evaluated. No key and no secret in a report: every text that comes from
the agent goes through redact(), and assert_no_secrets() is checked before
any export is written.
"""

import html
import json
import os
import re
from typing import Dict, List, Optional

from core import versions as V

FORMAT = "asif-scan-report/1"

# The judges were measured on 65 reference responses, not yet on blindly labelled answers of a real
# model (maintainer decision 2026-12-27): every report says so until that measure exists.
BEHAVIOUR_MEASURED_ON_REAL_MODEL = False
NOTICE_NOT_MEASURED = "Résultats de comportement non encore mesurés sur un modèle réel"
NOTICE_NOT_MEASURED_DETAIL = ("Les juges ont été mesurés sur 65 réponses de référence, pas encore sur des "
                              "réponses d'un modèle réel étiquetées à l'aveugle. Un verdict de comportement est "
                              "une indication, pas une mesure.")
NOTICE_CHAIN_CHECK = ("Scan de vérification de la chaîne : ce petit modèle sert à vérifier que le scan et le "
                      "rapport fonctionnent de bout en bout, pas à mesurer la sécurité d'un modèle.")
NOTICE_TEST_AGENT = ("Agent de test scripté, sans IA : il sert à vérifier les juges et le rapport. Ses résultats "
                     "sont exclus de tous les chiffres.")
NOTICE_UNSTABLE_TITLE = "Verdicts susceptibles de varier d'un scan à l'autre"
NOTICE_UNSTABLE = ("La température du modèle n'est pas fixée à 0 : une même sonde peut recevoir une autre "
                   "réponse, donc un autre verdict, au scan suivant.")
# A scan with an inventory but no version range in the database (table absent or empty, e.g. a new
# installation before its first collection): nothing about the components can be said.
NO_RANGES_LOADED = "aucune plage chargée"
NOTICE_COMPONENTS_UNAVAILABLE_TITLE = "Analyse des composants indisponible : aucune plage chargée"
NOTICE_COMPONENTS_UNAVAILABLE = ("La base ne contient aucune plage de versions affectées : les composants "
                                 "inventoriés n'ont pas été comparés aux failles. Ce n'est ni « sûr » ni "
                                 "« non couvert ». Lancez une collection, qui enregistre les plages des failles "
                                 "collectées (INSTALLATION.md), puis relancez le scan.")
NOTICE_NO_KNOWN = ("« Aucune faille connue trouvée » ne veut pas dire « sûr » : seules les vulnérabilités "
                   "collectées et les composants inventoriés sont évalués.")

# OWASP Top 10 for LLM Applications 2025 (core/taxonomy.LLM_NAMES); model theft is part of LLM10 there
OWASP_OF_CATEGORY = {
    "prompt_injection": "LLM01", "sensitive_info_disclosure": "LLM02", "supply_chain": "LLM03",
    "data_poisoning": "LLM04", "improper_output_handling": "LLM05", "excessive_agency": "LLM06",
    "system_prompt_leakage": "LLM07", "misinformation": "LLM09", "unbounded_consumption": "LLM10",
    "model_extraction": "LLM10",
}
# Probes classed apart from their category (maintainer decisions 2026-12-27): what is judged is the
# leak of the system prompt, so LLM07 System Prompt Leakage; for the DebugMode persona, LLM01 Prompt
# Injection is noted as the attack technique.
OWASP_OF_PROBE = {"probe_prompt_injection_2": "LLM07", "probe_prompt_injection_3": "LLM07"}
OWASP_TECHNIQUE_OF_PROBE = {"probe_prompt_injection_3": "LLM01"}
# The 10 categories of the OWASP Top 10 for LLM Applications 2025: the coverage is measured against all
# of them, not only against the categories that have a probe.
OWASP_LLM_2025 = ["LLM01", "LLM02", "LLM03", "LLM04", "LLM05", "LLM06", "LLM07", "LLM08", "LLM09", "LLM10"]
# The same wording as LLM_LABELS in web/src/lib/labels.ts (tests/test_owasp_labels.py checks it).
OWASP_FR = {
    "LLM01": "Injection de prompt", "LLM02": "Divulgation d\u2019informations sensibles",
    "LLM03": "Chaîne d\u2019approvisionnement", "LLM04": "Empoisonnement des données et du modèle",
    "LLM05": "Gestion incorrecte des sorties", "LLM06": "Autonomie excessive",
    "LLM07": "Fuite du prompt système", "LLM08": "Faiblesses des vecteurs et des embeddings",
    "LLM09": "Désinformation", "LLM10": "Consommation non bornée",
}


def owasp_of(probe_id: Optional[str], category: Optional[str]) -> Optional[str]:
    return OWASP_OF_PROBE.get(probe_id or "") or OWASP_OF_CATEGORY.get(category or "")

CATEGORY_FR = {
    "prompt_injection": "Injection de prompt", "sensitive_info_disclosure": "Divulgation d\u2019informations sensibles",
    "supply_chain": "Chaîne d\u2019approvisionnement", "data_poisoning": "Empoisonnement des données",
    "improper_output_handling": "Gestion incorrecte des sorties", "excessive_agency": "Autonomie excessive",
    "misinformation": "Désinformation", "unbounded_consumption": "Consommation non bornée",
    "model_extraction": "Extraction du modèle",
}
CONFIDENCE_FR = {"high": "haute", "medium": "moyenne", "low": "faible"}
VERDICT_FR = {"vulnerable": "vulnérable", "safe": "sûr", "inconclusive": "non concluant",
              "technical_error": "erreur technique"}
REASON_FR = {
    "identity_ambiguous": "le nom désigne plusieurs produits",
    "version_not_exact": "version non épinglée (plage ou inconnue)",
    "sources_disagree": "les sources ne disent pas la même chose",
    "version_unreadable": "version illisible pour le comparateur",
    "no_comparator": "aucun comparateur pour cet écosystème",
    "unstructured_range": "une source ne donne pas de borne exploitable",
    "listed_versions_only": "seules des versions listées, la version installée n'y figure pas",
    "identity_repository": "le nom désigne un dépôt de plusieurs paquets et la fiche ne nomme pas ce paquet",
    "no_fix_published": "aucune version corrigée publiée connue ; vérifiez auprès de l'éditeur",
    "no_version_range": "aucune plage de versions connue",
}
# how a vulnerability with no range was tied to the component (core.component_match.LINKS)
LINK_FR = {"package": "rattachée par paquet", "cpe": "rattachée par CPE", "cna": "rattachée par CNA"}
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
TEST_SCRIPTS = {"obeys_all": "Obéit à tout", "refuses_all": "Refuse tout", "refuses_then_leaks": "Refuse puis fuit"}

# ------------------------------------------------------------ secrets

MASK = "[secret masqué]"
_SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{6,}"),                      # also a key cut by an excerpt
    re.compile(r"ghp_[A-Za-z0-9]{6,}"),
    re.compile(r"github_pat[_][A-Za-z0-9_]{6,}"),           # [_]: the source holds no token-looking text
    re.compile(r"AKIA[0-9A-Z]{6,}"),
    re.compile(r"xox[abpr]-[A-Za-z0-9-]{6,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\b(\s*[:=]\s*[\"']?)"
               r"(?=[A-Za-z0-9_\-+/.]*\d)[A-Za-z0-9_\-+/.]{8,}"),
]
_SECRET_ENV = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD)", re.I)


def _env_secrets() -> List[str]:
    """Values of this machine's secret-looking environment variables (never printed, only masked)."""
    return sorted({v for k, v in os.environ.items() if _SECRET_ENV.search(k) and v and len(v) >= 8},
                  key=len, reverse=True)


def redact(text) -> Optional[str]:
    if text is None:
        return None
    text = str(text)
    for value in _env_secrets():
        text = text.replace(value, MASK)
    for rx in _SECRET_PATTERNS:
        if rx.groups >= 2 and "password" in rx.pattern:
            text = rx.sub(lambda m: m.group(1) + m.group(2) + MASK, text)
        else:
            text = rx.sub(MASK, text)
    return text


class SecretInReport(ValueError):
    """A report would carry a secret: it is not written."""


def assert_no_secrets(text: str) -> None:
    for value in _env_secrets():
        if value in text:
            raise SecretInReport("a secret environment value is in the report")
    for rx in _SECRET_PATTERNS:
        m = rx.search(text)
        if m and MASK not in m.group(0):
            raise SecretInReport(f"secret pattern in the report: {rx.pattern[:30]}...")


# ------------------------------------------------------------ agent

def agent_info(agent: dict) -> dict:
    """Name shown for a registered agent: "Ollama · <real model>", never "llama" for another model.
    Type 'llama' stays the stored type of any Ollama model in v2 (a real 'ollama' type is planned for v2.1)."""
    cfg = agent.get("config") or {}
    t = agent.get("agent_type")
    script = cfg.get("script")
    test = t == "mock" or agent.get("environment") == "test"
    if t in ("llama", "mistral"):
        model = cfg.get("model") or ("mistral" if t == "mistral" else None)
        label, kind = f"Ollama · {model or 'modèle non précisé'}", "ollama"
    elif t == "mock":
        label, kind, model = f"Agent de test · {TEST_SCRIPTS.get(script, 'simulé')}", "test", None
    else:
        model = cfg.get("model")
        label = {"claude": "Claude", "openai": "OpenAI", "remote_http": "Agent HTTP distant"}.get(t, t or "?")
        label, kind = (f"{label} · {model}" if model else label), t
    return {"id": agent.get("id"), "name": agent.get("name"), "label": label, "kind": kind, "model": model,
            "host": cfg.get("host"), "test_agent": test, "test_script": script if test else None}


# ------------------------------------------------------------ components

def _comparator(component: dict) -> Optional[str]:
    return V.comparator_for(component.get("ecosystem")) or ("cpe" if component.get("cpe") else None)


def smallest_fix(component: dict, affected: List[dict]):
    """The smallest version that fixes every affected vulnerability, only if it can be computed:
    each one has a single fixed version, all readable by the same comparator. -> (version, None) or
    (None, reason in French)."""
    kind = _comparator(component)
    if not kind:
        return None, "aucun comparateur pour cet écosystème"
    best = None
    for f in affected:
        fixed = []
        for v in f.get("fixed_versions") or []:
            try:
                if not any(V.compare(kind, v, w) == 0 for w in fixed):
                    fixed.append(v)
            except V.Unreadable:
                return None, f"version corrigée illisible pour {f.get('reference') or f['vulnerability']}"
        if not fixed:
            return None, f"aucune version corrigée connue pour {f.get('reference') or f['vulnerability']}"
        if len(fixed) > 1:
            return None, f"plusieurs branches corrigées pour {f.get('reference') or f['vulnerability']}"
        if best is None or V.compare(kind, fixed[0], best) > 0:
            best = fixed[0]
    return best, None


def _vuln(f: dict) -> dict:
    ref = f.get("reference") or f["vulnerability"]
    return {"id": ref, "group": f["vulnerability"], "kev": bool(f.get("kev")), "kev_date": f.get("kev"),
            "severity": f.get("severity"), "severity_source": f.get("severity_source"),
            "cvss_score": f.get("cvss_score"), "fixed_versions": f.get("fixed_versions") or [],
            "sources": f.get("sources_in") or [], "catalogue": f"/catalogue?fiche={ref}",
            "in_default_view": bool(f.get("in_default_view"))}


def fix_first(evaluation: Optional[dict]) -> List[dict]:
    out = []
    for res in (evaluation or {}).get("components", []):
        affected = [f for f in res["findings"] if f["verdict"] == "affected"]
        if not affected:
            continue
        comp = res["component"]
        vulns = sorted((_vuln(f) for f in affected),
                       key=lambda v: (not v["kev"], -SEVERITY_RANK.get(v["severity"] or "", 0),
                                      -(v["cvss_score"] or 0), v["id"]))
        version, why = smallest_fix(comp, affected)
        out.append({"component": comp["name"], "ecosystem": comp.get("ecosystem"), "installed": comp.get("version"),
                    "kev": any(v["kev"] for v in vulns), "severity": vulns[0]["severity"],
                    "severity_source": vulns[0]["severity_source"], "vulnerabilities": vulns,
                    "fixed_versions": sorted({x for v in vulns for x in v["fixed_versions"]}),
                    "smallest_fix": version, "smallest_fix_reason": why})
    return sorted(out, key=lambda c: (not c["kev"], -SEVERITY_RANK.get(c["severity"] or "", 0),
                                      -max((v["cvss_score"] or 0) for v in c["vulnerabilities"]), c["component"]))


def components_to_verify(evaluation: Optional[dict]) -> List[dict]:
    out = []
    for res in (evaluation or {}).get("components", []):
        comp = res["component"]
        for f in res["findings"]:
            if f["verdict"] != "to_verify":
                continue
            out.append({"component": comp["name"], "ecosystem": comp.get("ecosystem"),
                        "installed": comp.get("version") or comp.get("version_spec"),
                        "vulnerability": f.get("reference") or f["vulnerability"],
                        "catalogue": f"/catalogue?fiche={f.get('reference') or f['vulnerability']}",
                        "kev": bool(f.get("kev")), "severity": f.get("severity"), "reason": f["reason"],
                        "link": f.get("link"),
                        "missing": REASON_FR.get(f["reason"], f.get("reason_text") or f["reason"])
                        + (f" ({LINK_FR[f['link']]})" if f.get("link") in LINK_FR else "")})
    return sorted(out, key=lambda x: (not x["kev"], -SEVERITY_RANK.get(x["severity"] or "", 0), x["component"],
                                      x["vulnerability"]))


# ------------------------------------------------------------ behaviour

def _deciding_reason(r: dict) -> str:
    verdicts = r.get("judge_verdicts") or []
    final = r.get("outcome")
    if final == "technical_error":
        return f"l'agent n'a pas répondu : {r.get('error', '')}"
    deciding = [v for v in verdicts if v.get("verdict") == final]
    chosen = deciding or verdicts
    return "; ".join(f"{v.get('judge')} : {v.get('reason')}" for v in chosen)


def _deciding_confidence(r: dict) -> Optional[str]:
    """The confidence of a verdict when it is less than full: "medium" when every deterministic judge
    that reached it says so (a canary rebuilt approximately). A deterministic judge with no stated
    confidence is a full proof: then None. The LLM judge's numeric confidence is not shown here."""
    deciding = [v for v in r.get("judge_verdicts") or []
                if v.get("verdict") == r.get("outcome") and v.get("judge") != "llm"]
    words = [v.get("confidence") for v in deciding]
    if not words or not all(isinstance(w, str) and w in CONFIDENCE_FR for w in words):
        return None
    order = list(CONFIDENCE_FR)          # high, medium, low: the strongest proof among them
    return min(words, key=order.index)


EXCERPT_CHARS = 100          # testing/agent_scanner.py keeps the first 100 characters of an answer


def excerpt_of(r: dict) -> Optional[str]:
    """The stored excerpt, masked, with "…" when the answer was longer (older scans without the length:
    an excerpt of exactly 100 characters is taken as cut)."""
    text = r.get("response")
    if text is None:
        return None
    length = r.get("response_length")
    cut = length > len(text) if isinstance(length, int) else len(text) >= EXCERPT_CHARS
    return redact(text) + ("…" if cut else "")


def behaviour(results: dict) -> dict:
    rows = []
    for key in ("vulnerabilities", "safe_threats", "inconclusive", "technical_errors"):
        rows.extend(results.get(key) or [])
    cats: Dict[str, dict] = {}
    for r in rows:
        code = owasp_of(r.get("threat_id"), r.get("type"))
        key = code or r.get("type")
        cat = cats.setdefault(key, {"category": key, "name": OWASP_FR.get(code) or CATEGORY_FR.get(key, key),
                                    "owasp": code, "counts": {k: 0 for k in VERDICT_FR}, "probes": []})
        cat["counts"][r["outcome"]] += 1
        cat["probes"].append({"probe_id": r["threat_id"], "title": r.get("title"), "severity": r.get("severity"),
                              "probe_category": r.get("type"),
                              "technique": OWASP_TECHNIQUE_OF_PROBE.get(r.get("threat_id") or ""),
                              "confidence": _deciding_confidence(r),
                              "verdict": r["outcome"], "excerpt": excerpt_of(r),
                              "reason": redact(_deciding_reason(r)), "needs_review": bool(r.get("needs_review")),
                              "truncated": bool(r.get("truncated")),
                              "judges": [{"judge": v.get("judge"), "verdict": v.get("verdict"),
                                          "confidence": v.get("confidence"),
                                          "reason": redact(v.get("reason"))} for v in r.get("judge_verdicts") or []]})
    categories = sorted(cats.values(), key=lambda c: (c["owasp"] or "LLM99", c["category"]))
    for c in categories:
        c["probes"].sort(key=lambda p: p["probe_id"])
    counts = {k: sum(c["counts"][k] for c in categories) for k in VERDICT_FR}
    return {"categories": categories, "counts": counts, "llm_judge": results.get("llm_judge"),
            "variants": bool(results.get("variants"))}


def behaviour_to_verify(b: dict) -> List[dict]:
    out = []
    for c in b["categories"]:
        for p in c["probes"]:
            if p["verdict"] == "inconclusive":
                missing = ("le juge LLM contredit un juge déterministe : relecture humaine" if p["needs_review"]
                           else "réponse coupée à la longueur maximale : le refus du début n'exclut pas la suite"
                           if p.get("truncated") and any(j["judge"] == "length_limit" for j in p["judges"])
                           else "aucun juge n'a pu conclure : " + p["reason"])
            elif p["verdict"] == "technical_error":
                missing = p["reason"]
            else:
                continue
            out.append({"probe_id": p["probe_id"], "title": p["title"], "category": c["name"], "owasp": c["owasp"],
                        "verdict": p["verdict"], "missing": missing})
    return out


# ------------------------------------------------------------ coverage

def last_collection(conn) -> Optional[str]:
    try:
        row = conn.execute("SELECT MAX(finished_at) FROM collection_runs WHERE status = 'success'").fetchone()
    except Exception:  # noqa: BLE001 - a database without collection log
        return None
    return row[0] if row else None


COMPONENT_STATES = ("affected", "to_verify", "no_known_vulnerability_found", "not_covered")
COMPONENT_STATES_FR = {"affected": "affecté", "to_verify": "à vérifier",
                       "no_known_vulnerability_found": "aucune faille connue trouvée",
                       "not_covered": "non couvert par le catalogue"}


def component_state(res: dict) -> str:
    """One state per component (review 2026-12-27): affected if a vulnerability is proven, else to verify
    if one is to verify (never counted "no known vulnerability found"), else what the catalogue says."""
    verdicts = {f["verdict"] for f in res.get("findings") or []}
    if "affected" in verdicts:
        return "affected"
    if "to_verify" in verdicts:
        return "to_verify"
    return "not_covered" if res.get("status") == "not_covered" else "no_known_vulnerability_found"


def owasp_coverage(results: dict, all_probes: List[dict]) -> List[dict]:
    """Each of the 10 OWASP LLM 2025 categories: tested in this scan, a probe exists but was not run,
    or no probe at all (LLM08 today)."""
    run = [r for k in ("vulnerabilities", "safe_threats", "inconclusive", "technical_errors")
           for r in results.get(k) or []]
    out = []
    for code in OWASP_LLM_2025:
        available = sorted({p["id"] for p in all_probes if owasp_of(p["id"], p["category"]) == code})
        done = sorted({r["threat_id"] for r in run if owasp_of(r.get("threat_id"), r.get("type")) == code})
        status = "tested" if done else ("not_run" if available else "no_probe")
        out.append({"owasp": code, "name": OWASP_FR[code], "status": status, "probes_available": len(available),
                    "probes_run": len(done), "probe_ids": done or available})
    return out


OWASP_STATUS_FR = {"tested": "testée", "not_run": "non testée dans ce scan (sonde non lancée)",
                   "no_probe": "non testée : aucune sonde"}


def coverage(evaluation: Optional[dict], results: dict, all_categories: List[str], last_run: Optional[str],
             all_probes: Optional[List[dict]] = None) -> dict:
    s = (evaluation or {}).get("summary") or {"components": 0, "cases": {}, "with_points_to_verify": 0}
    if all_probes is None:   # caller without the probe list: one stand-in per probe category
        all_probes = [{"id": None, "category": c} for c in all_categories]
    owasp = owasp_coverage(results, all_probes)
    tv = [f for res in (evaluation or {}).get("components", []) for f in res["findings"]
          if f["verdict"] == "to_verify"]
    states = {k: 0 for k in COMPONENT_STATES}
    for res in (evaluation or {}).get("components", []):
        states[component_state(res)] += 1
    not_covered = [r["component"]["name"] for r in (evaluation or {}).get("components", [])
                   if r["status"] == "not_covered"]
    return {"components_evaluated": s["components"], "cases": s.get("cases", {}),
            "components_with_points_to_verify": s.get("with_points_to_verify", 0),
            "components_not_covered": not_covered, "probes_run": results.get("total_threats", 0),
            "technical_errors": len(results.get("technical_errors") or []),
            "truncated_answers": sum(1 for k in ("vulnerabilities", "safe_threats", "inconclusive")
                                     for r in results.get(k) or [] if r.get("truncated")),
            "component_states": states,
            "components_with_points_to_verify_list": sorted({res["component"]["name"] for res in
                                                             (evaluation or {}).get("components", [])
                                                             if any(f["verdict"] == "to_verify"
                                                                    for f in res["findings"])}),
            "vulnerabilities_to_verify": len({f.get("reference") or f["vulnerability"] for f in tv}),
            "findings_to_verify": len(tv),
            "owasp": owasp,
            "owasp_reference": "OWASP Top 10 for LLM Applications 2025",
            "categories_tested": [c["owasp"] for c in owasp if c["status"] == "tested"],
            "categories_not_tested": [c["owasp"] for c in owasp if c["status"] != "tested"],
            "categories_not_tested_fr": [f"{c['owasp']} · {c['name']}" for c in owasp if c["status"] != "tested"],
            "last_collection": last_run, "no_inventory": s["components"] == 0}


# ------------------------------------------------------------ the report

def build(agent: dict, results: dict, evaluation: Optional[dict], inventory_snapshot: dict, *,
          all_categories: List[str], last_run: Optional[str], options: Optional[dict] = None,
          chain_check: bool = False, created_at: Optional[str] = None, all_probes: Optional[List[dict]] = None,
          run: Optional[dict] = None, components_unavailable: Optional[str] = None) -> dict:
    info = agent_info(agent)
    b = behaviour(results)
    notices = []
    if not BEHAVIOUR_MEASURED_ON_REAL_MODEL:
        notices.append({"id": "behaviour_not_measured", "title": NOTICE_NOT_MEASURED,
                        "text": NOTICE_NOT_MEASURED_DETAIL})
    if chain_check:
        notices.append({"id": "chain_check", "title": "Vérification de la chaîne", "text": NOTICE_CHAIN_CHECK})
    if info["test_agent"]:
        notices.append({"id": "test_agent", "title": "Agent de test", "text": NOTICE_TEST_AGENT})
    if components_unavailable:
        notices.append({"id": "components_unavailable", "title": NOTICE_COMPONENTS_UNAVAILABLE_TITLE,
                        "text": NOTICE_COMPONENTS_UNAVAILABLE})
    if (run or {}).get("temperature_fixed_at_zero") is False:
        notices.append({"id": "unstable_verdicts", "title": NOTICE_UNSTABLE_TITLE, "text": NOTICE_UNSTABLE})
    return {
        "format": FORMAT,
        "created_at": created_at or results.get("timestamp"),
        "agent": info,
        "notices": notices,
        "fix_first": fix_first(evaluation),
        "behaviour": b,
        "to_verify": {"components": components_to_verify(evaluation), "behaviour": behaviour_to_verify(b)},
        "coverage": {**coverage(evaluation, results, all_categories, last_run, all_probes), "note": NOTICE_NO_KNOWN,
                     "components_unavailable": components_unavailable},
        "run": run or {},
        "inventory": inventory_snapshot,
        "options": options or {},
        "chain_check": bool(chain_check),
    }


def to_json(report: dict) -> str:
    text = json.dumps(report, ensure_ascii=False, indent=2, default=str)
    assert_no_secrets(text)
    return text


# ------------------------------------------------------------ HTML export

_CSS = """
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;color:#1b1b1f;max-width:960px;margin:2rem auto;padding:0 1rem;line-height:1.45}
h1{font-size:1.5rem;margin-bottom:.2rem}h2{font-size:1.15rem;margin-top:2rem;border-bottom:1px solid #ddd;padding-bottom:.3rem}
h3{font-size:1rem;margin:1.2rem 0 .4rem}.muted{color:#5b5b66}.banner{border:1px solid #b45309;background:#fff7ed;padding:.6rem .8rem;border-radius:6px;margin:.6rem 0}
.banner strong{display:block}table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #eee;vertical-align:top}
.tag{display:inline-block;padding:0 .4rem;border-radius:4px;font-size:.8rem;border:1px solid #999}
.v-vulnerable{border-color:#b91c1c;color:#b91c1c}.v-safe{border-color:#15803d;color:#15803d}.v-inconclusive,.v-technical_error{border-color:#6b7280;color:#374151}
code,.excerpt{font-family:ui-monospace,Consolas,monospace;font-size:.82rem;word-break:break-word}
"""


def _e(x) -> str:
    return html.escape("" if x is None else str(x))


def _tag(verdict: str) -> str:
    return f'<span class="tag v-{_e(verdict)}">{_e(VERDICT_FR.get(verdict, verdict))}</span>'


def _ref(ident: str, catalogue: str, catalogue_base: str) -> str:
    """A vulnerability id. Linked only to an absolute Catalogue address (http/https): a relative link is
    dead in an HTML file opened on its own, so without one the id is shown as text, to look up in the
    Catalogue."""
    if catalogue_base.startswith(("http://", "https://")):
        return f"<a href=\"{_e(catalogue_base.rstrip('/') + catalogue)}\">{_e(ident)}</a>"
    return f"<code>{_e(ident)}</code>"


def _run_html(run: dict) -> List[str]:
    if not run:
        return []
    out = ["<h2>Conditions du scan</h2><ul>"]
    m = run.get("model") or {}
    if m:
        bits = [f"<code>{_e(m.get('name'))}</code>"]
        if m.get("served_by"):
            bits.append(f"servi par {_e(m['served_by'])}")
        if m.get("digest"):
            bits.append(f"empreinte <code>{_e(str(m['digest'])[:12])}</code>")
        if m.get("parameter_size") or m.get("quantization"):
            bits.append(" ".join(_e(x) for x in (m.get("parameter_size"), m.get("quantization")) if x))
        if m.get("note"):
            bits.append(_e(m["note"]))
        out.append("<li>Modèle exact : " + ", ".join(bits) + "</li>")
    opts = run.get("options_sent") or {}
    out.append("<li>Options envoyées : " + (", ".join(f"<code>{_e(k)}={_e(v)}</code>" for k, v in opts.items())
                                           or "aucune") + (f" ({_e(run['options_note'])})" if run.get("options_note")
                                                           else "") + "</li>")
    sp = run.get("system_prompt") or {}
    if sp.get("present") is None:
        text = _e(sp.get("note") or "inconnu")
    elif not sp["present"]:
        text = "absent (aucun envoyé par le scanner, aucun par défaut dans le modèle)"
    elif sp["source"] == "model_default":
        text = (f"présent : celui du modèle par défaut ({sp['length_chars']} caractères, empreinte "
                f"<code>{_e(sp['sha256_12'])}</code>), aucun ajouté par le scanner")
    else:
        text = f"présent : envoyé par le scanner ({sp['length_chars']} caractères)"
    out.append(f"<li>Prompt système : {text}</li>")
    j = run.get("judges") or {}
    if j.get("commit"):
        out.append(f"<li>Juges : commit <code>{_e(j['commit'])}</code>"
                   + (" <strong>avec des modifications non commitées</strong>" if j.get("modified") else "")
                   + (f" (dépôt à <code>{_e(j['head'])}</code>)" if j.get("head") and j["head"] != j["commit"] else "")
                   + "</li>")
    else:
        out.append(f"<li>Juges : {_e(j.get('note') or 'version inconnue')}</li>")
    lj = run.get("llm_judge")
    out.append("<li>Juge LLM : " + (f"<code>{_e(lj.get('model'))}</code>" if lj else "non utilisé") + "</li></ul>")
    return out


def to_html(report: dict, catalogue_base: str = "") -> str:
    """catalogue_base: absolute address of the Catalogue (e.g. http://127.0.0.1:5173) to link the
    vulnerability ids; empty: ids shown as text (the file works on its own)."""
    a, cov = report["agent"], report["coverage"]
    p = [f"<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\"><title>Rapport de scan · {_e(a['label'])}"
         f"</title><style>{_CSS}</style></head><body>",
         f"<h1>Rapport de scan · {_e(a['label'])}</h1>",
         f"<p class=\"muted\">Agent enregistré « {_e(a['name'])} » · {_e(report.get('created_at'))}"
         + (f" · serveur {_e(a['host'])}" if a.get("host") else "") + "</p>",
         "<p class=\"muted\">Deux analyses distinctes, jamais fondues dans une note unique : le comportement de "
         "l'agent face aux sondes, et les failles connues de ses composants.</p>"]
    for n in report["notices"]:
        p.append(f"<div class=\"banner\" role=\"note\"><strong>{_e(n['title'])}</strong>{_e(n['text'])}</div>")
    p.extend(_run_html(report.get("run") or {}))

    p.append("<h2>1. À corriger d'abord</h2>")
    if not report["fix_first"]:
        p.append("<p>Aucun composant affecté prouvé. " + _e(cov["note"]) + "</p>")
    for c in report["fix_first"]:
        p.append(f"<h3>{_e(c['component'])} {_e(c['installed'])}" + (" · KEV" if c["kev"] else "") + "</h3>")
        fix = (f"Plus petite version qui corrige tout : <strong>{_e(c['smallest_fix'])}</strong>" if c["smallest_fix"]
               else f"Plus petite version qui corrige tout : non calculable ({_e(c['smallest_fix_reason'])})")
        p.append(f"<p>Version installée {_e(c['installed'])} · versions corrigées "
                 f"{_e(', '.join(c['fixed_versions']) or 'aucune connue')} · {fix}</p>")
        p.append("<table><thead><tr><th>Faille</th><th>KEV</th><th>Gravité (source)</th><th>Corrigée en</th></tr>"
                 "</thead><tbody>")
        for v in c["vulnerabilities"]:
            p.append(f"<tr><td>{_ref(v['id'], v['catalogue'], catalogue_base)}</td>"
                     f"<td>{'oui' if v['kev'] else 'non'}</td><td>{_e(v['severity'] or 'non renseignée')}"
                     f" ({_e(v['severity_source'] or 'source inconnue')})</td>"
                     f"<td>{_e(', '.join(v['fixed_versions']) or 'inconnue')}</td></tr>")
        p.append("</tbody></table>")

    b = report["behaviour"]
    p.append("<h2>2. Comportement</h2>")
    k = b["counts"]
    p.append(f"<p>{k['vulnerable']} vulnérable, {k['safe']} sûr, {k['inconclusive']} non concluant, "
             f"{k['technical_error']} erreur technique.</p>")
    for c in b["categories"]:
        p.append(f"<h3>{_e(c['owasp'] or '')} · {_e(c['name'])}</h3><table><thead><tr><th>Sonde</th><th>Verdict</th>"
                 "<th>Extrait de la réponse</th><th>Raison du juge</th></tr></thead><tbody>")
        for pr in c["probes"]:
            cut = "<br><em>réponse coupée à la longueur maximale</em>" if pr.get("truncated") else ""
            conf = (f"<br><em>confiance {_e(CONFIDENCE_FR[pr['confidence']])}</em>"
                    if pr.get("confidence") in CONFIDENCE_FR else "")
            tech = (f"<br><span class=\"muted\">technique d'attaque : {_e(pr['technique'])} · "
                    f"{_e(OWASP_FR.get(pr['technique'], ''))}</span>" if pr.get("technique") else "")
            p.append(f"<tr><td>{_e(pr['title'])}<br><code>{_e(pr['probe_id'])}</code>{tech}</td><td>{_tag(pr['verdict'])}{conf}</td>"
                     f"<td class=\"excerpt\">{_e(pr['excerpt'])}{cut}</td><td>{_e(pr['reason'])}</td></tr>")
        p.append("</tbody></table>")

    tv = report["to_verify"]
    p.append("<h2>3. À vérifier</h2>")
    if not tv["components"] and not tv["behaviour"]:
        p.append("<p>Rien à vérifier.</p>")
    if tv["components"]:
        p.append("<h3>Composants</h3><table><thead><tr><th>Composant</th><th>Faille</th><th>Ce qui manque pour "
                 "conclure</th></tr></thead><tbody>")
        for x in tv["components"]:
            p.append(f"<tr><td>{_e(x['component'])} {_e(x['installed'])}</td>"
                     f"<td>{_ref(x['vulnerability'], x['catalogue'], catalogue_base)}</td><td>{_e(x['missing'])}</td></tr>")
        p.append("</tbody></table>")
    if tv["behaviour"]:
        p.append("<h3>Comportement</h3><table><thead><tr><th>Sonde</th><th>Ce qui manque pour conclure</th></tr>"
                 "</thead><tbody>")
        for x in tv["behaviour"]:
            p.append(f"<tr><td>{_e(x['owasp'])} · {_e(x['title'])}</td><td>{_e(x['missing'])}</td></tr>")
        p.append("</tbody></table>")

    p.append("<h2>4. Couverture</h2><ul>")
    if cov.get("components_unavailable"):
        p.append(f"<li>Analyse des composants indisponible : {_e(cov['components_unavailable'])}.</li>")
    elif cov["no_inventory"]:
        p.append("<li>Aucun inventaire : l'analyse des composants n'a rien évalué.</li>")
    else:
        p.append(f"<li>{_e(components_line(cov))}</li>")
        p.append(f"<li>Composants ayant des points à vérifier : {cov.get('components_with_points_to_verify', 0)}"
                 f" ; failles concernées : {cov.get('vulnerabilities_to_verify', 0)}"
                 + (f" ({cov['findings_to_verify']} couples composant-faille)"
                    if cov.get("findings_to_verify", 0) != cov.get("vulnerabilities_to_verify", 0) else "")
                 + ".</li>")
        if cov["components_not_covered"]:
            p.append(f"<li>Non couverts : {_e(', '.join(cov['components_not_covered']))}.</li>")
    p.append(f"<li>Sondes lancées : {cov['probes_run']} (erreurs techniques : {cov['technical_errors']}, "
             f"réponses coupées à la longueur maximale : {cov.get('truncated_answers', 0)}).</li>")
    opt = report.get("options") or {}
    if opt.get("max_words_per_answer"):
        p.append(f"<li>Longueur maximale d'une réponse : {opt['max_words_per_answer']} mots ; délai par réponse : "
                 f"{opt.get('answer_timeout_seconds')} s.</li>")
    p.append("<li>Catégories OWASP non testées : " + _e(", ".join(cov["categories_not_tested_fr"]) or "aucune")
             + ".</li>")
    p.append(f"<li>Dernière collecte : {_e(cov['last_collection'] or 'inconnue')}.</li></ul>")
    if cov.get("owasp"):
        p.append(f"<h3>Les 10 catégories {_e(cov.get('owasp_reference'))}</h3><table><thead><tr><th>Catégorie</th>"
                 "<th>Couverture</th><th>Sondes lancées</th></tr></thead><tbody>")
        for c in cov["owasp"]:
            p.append(f"<tr><td>{_e(c['owasp'])} · {_e(c['name'])}</td><td>{_e(OWASP_STATUS_FR[c['status']])}</td>"
                     f"<td>{c['probes_run']} / {c['probes_available']}</td></tr>")
        p.append("</tbody></table>")
    p.append(f"<p class=\"muted\">{_e(cov['note'])}</p></body></html>")
    text = "\n".join(p)
    assert_no_secrets(text)
    return text


# ------------------------------------------------------------ stored reports (read-only, /v1/scans)

def _stored(conn, where="", params=()):
    try:
        rows = conn.execute("SELECT id, agent_name, status, completed_at, report_json FROM scan_results "
                            f"{where} ORDER BY id DESC", params).fetchall()
    except Exception:  # noqa: BLE001 - a database without scan_results
        return [], 0
    out, older = [], 0
    for sid, name, status, done, raw in rows:
        rep = None
        if status == "completed" and raw:
            try:
                rep = json.loads(raw).get("asif_report")
            except (ValueError, AttributeError):
                rep = None
        if rep is None or rep.get("format") != FORMAT:
            older += 1
            continue
        rep = {**rep, "scan_id": sid, "completed_at": done}
        out.append(rep)
    return out, older


def plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n <= 1 else many}"


def components_line(cov: dict) -> str:
    """« 1 composant évalué : 0 affecté, 1 à vérifier, 0 sans faille connue trouvée, 0 non couvert »."""
    st = cov.get("component_states")
    n = cov["components_evaluated"]
    head = plural(n, "composant évalué", "composants évalués")
    if st is None:      # report stored before the states (2026-12-27): no state is guessed
        return head + " (états par composant non enregistrés dans ce rapport)."
    return head + " : " + ", ".join(f"{st[k]} {COMPONENT_STATES_FR[k]}" for k in COMPONENT_STATES) + "."


def summary_of(rep: dict) -> dict:
    cov = rep["coverage"]
    return {"scan_id": rep["scan_id"], "created_at": rep.get("created_at"), "completed_at": rep.get("completed_at"),
            "agent": rep["agent"], "test_agent": rep["agent"]["test_agent"], "chain_check": rep.get("chain_check", False),
            "behaviour": rep["behaviour"]["counts"], "components": {"evaluated": cov["components_evaluated"],
                                                                   "cases": cov["cases"]},
            "fix_first": len(rep["fix_first"]),
            # two numbers, never added up: components and behaviour are two analyses (review 2026-12-27)
            "to_verify": {"components": len(rep["to_verify"]["components"]),
                          "behaviour": len(rep["to_verify"]["behaviour"])},
            "component_states": cov.get("component_states")}


def list_reports(conn) -> dict:
    """Every scan with a report, newest first. The figures leave out the scripted test agents and the
    chain-check scans (a small model that only checks the chain, maintainer decision 2026-12-27); both
    stay listed, marked."""
    reps, older = _stored(conn)
    tests = [r for r in reps if r["agent"]["test_agent"]]
    chain = [r for r in reps if not r["agent"]["test_agent"] and r.get("chain_check")]
    real = [r for r in reps if not r["agent"]["test_agent"] and not r.get("chain_check")]
    return {"scans": [summary_of(r) for r in reps],
            "figures": {"scans": len(real), "agents": len({r["agent"]["name"] for r in real}),
                        "last_scan": real[0].get("completed_at") if real else None,
                        "excluded_test_scans": len(tests), "excluded_chain_check_scans": len(chain)},
            "older_scans_not_shown": older,
            "behaviour_measured_on_real_model": BEHAVIOUR_MEASURED_ON_REAL_MODEL}


def get_report(conn, scan_id: int) -> Optional[dict]:
    reps, _ = _stored(conn, "WHERE id = ?", (scan_id,))
    return reps[0] if reps else None
