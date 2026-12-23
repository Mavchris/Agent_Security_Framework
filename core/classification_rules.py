"""
Classification on two axes, level 1 - rules only, no LLM (Vague D1 part 4).

  weakness_class  what kind of flaw (core.data_quality.WEAKNESS_CLASSES)
  ai_category     the AI mechanism: OWASP LLM Top 10 2025, adversarial_ml,
                  not_ai_specific, unknown (core.data_quality.AI_CATEGORIES)

Each axis carries its method (native, cwe_map, keywords, combined, default)
and its confidence (high, medium, low); one shared classification_reason
says why, axis by axis. Product/vendor come from published data only
(product_from_* below; the network part lives in
scripts/maintenance/reload_product_2026_12.py).

Developed on the DEV half of the reference set only
(tests/fixtures/golden_classification_dev.json); the TEST half is measured
once at the end.

Order of the weakness rules:
  1. not a flaw by nature (paper, ATLAS/ATT&CK technique, ATLAS case study)
     -> not_applicable, native. OpenSSF malicious package (MAL-*) ->
     supply_chain_malicious, native.
  2. published CWE (config/cwe_weakness_map.json): specific CWEs beat
     generic ones, '_priority' breaks ties; several specific families ->
     medium; only generic CWEs -> the text may name the flaw (combined),
     otherwise the generic class, low.
  3. no CWE: keywords in the text (English, plus the languages of the
     national sources: Chinese, Russian, Japanese, French). One family ->
     medium; several -> low, '_priority' wins; consequence words only
     ("remote code execution") -> low.
  4. nothing -> unknown (a flaw with no usable CWE). A repository (tool)
     with no flaw named -> not_applicable.

Order of the AI rules:
  1. ATLAS technique / case study -> config/atlas_category_map.json, native.
  2. AI-mechanism keywords (prompt injection, model loading, generated code
     run in a sandbox, agent allowlist...), several hits -> the case
     priority of the ATLAS map; some need the weakness class (combined).
  3. otherwise: a flaw -> not_ai_specific (default, low); anything else ->
     unknown.
MCP / agent rule (maintainer, 2026-12-12): a flaw in an MCP server or an
agent tool is not_ai_specific unless the text says the model triggers it,
except when the bypassed control exists to bound the model. Tie-break, in
this order (AI_PRIORITY): injected content that steers the model's actions
-> LLM01; sandbox for generated code bypassed -> LLM05; guardrail on the
agent's actions (allowlist / approval of its commands, tools, actions or
domains - not of users) bypassed -> LLM06.
Refined AFTER the single test measurement (maintainer, checkpoint 4,
2026-12-13): injected content that is only displayed without escaping
(weakness xss, no action of the model named) -> LLM05, not LLM01; the
LLM06 allowlist must be about the agent's commands/tools/actions/domains.
classification_reason lists every AI category detected, not only the one kept.
Also after the measurement (maintainer, 2026-12-13): on a product listed in
config/agent_products.json, a bypass of an approval or allowlist is an agent
guardrail (LLM06) even without the word "agent" in the sentence (not an
allowlist of users / senders / channels); xss whose content came in through
poisoning (LLM04/LLM08), not only prompt injection, is LLM05 too.

not_ai_specific means "no AI-specific mechanism detected by these rules",
not a proof that the flaw has nothing AI-specific (default, low confidence).
"""

import json
import os
import re
from collections import Counter
from typing import Dict, List, Optional, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CWE_MAP_PATH = os.path.join(ROOT, "config", "cwe_weakness_map.json")
ATLAS_MAP_PATH = os.path.join(ROOT, "config", "atlas_category_map.json")

_CACHE: Dict[str, dict] = {}


def _load(path):
    if path not in _CACHE:
        with open(path, encoding="utf-8") as f:
            _CACHE[path] = json.load(f)
    return _CACHE[path]


def _rx(*parts):
    return re.compile("|".join(parts), re.IGNORECASE)


# --- weakness keywords -------------------------------------------------------
# Strong: the text names the mechanism. Weak: only a consequence.
WEAKNESS_KEYWORDS = {
    "supply_chain_malicious": _rx(
        r"malicious (version|package|release|update|code was (injected|published))",
        r"compromised (version|release|package)s?", r"supply[- ]chain attack",
        r"package was compromised", r"恶意(软件)?包", r"вредоносн\w+ пакет"),
    "deserialization": _rx(r"deseriali[sz]", r"unpickl", r"pickle\.loads?", r"反序列化",
                           r"десериализ", r"デシリアライ", r"désérialis"),
    "injection_sql": _rx(r"sql injection", r"sql注入", r"sql-инъекц", r"внедрени\w+ sql",
                         r"sqlインジェクション", r"injection sql"),
    "injection_command": _rx(r"command injection", r"os command", r"shell metacharacter",
                             r"inject\w* (arbitrary |os |shell )?commands?", r"命令注入", r"命令执行",
                             r"выполнени\w+ произвольных команд", r"osコマンド", r"injection de commandes?"),
    "injection_code": _rx(r"code injection", r"\beval\(", r"\bexec\(", r"代码注入", r"внедрени\w+ кода",
                          r"コードインジェクション", r"injection de code(?! indirecte)"),
    "xss": _rx(r"cross[- ]site scripting", r"\bxss\b", r"跨站脚本", r"межсайтов\w+ (скриптинг|сценари)",
               r"クロスサイトスクリプティング"),
    "ssrf": _rx(r"server[- ]side request forgery", r"\bssrf\b", r"服务(器)?端请求伪造",
                r"подделк\w+ запрос\w+ на стороне сервера", r"サーバサイドリクエストフォージェリ"),
    "path_traversal": _rx(r"path traversal", r"directory traversal", r"\.\./", r"路径遍历", r"目录遍历",
                          r"обход\w* (пут|каталог)", r"パストラバーサル", r"traversée de répertoire"),
    "csrf": _rx(r"cross[- ]site request forgery", r"\bcsrf\b", r"dns rebinding", r"跨站请求伪造",
                r"межсайтов\w+ подделк", r"クロスサイトリクエストフォージェリ"),
    "race_condition": _rx(r"race condition", r"\btoctou\b", r"time[- ]of[- ]check", r"竞争条件", r"条件竞争",
                          r"состояни\w+ гонки", r"競合状態"),
    "authn": _rx(r"missing authentication", r"authentication bypass", r"bypass\w* (the )?authentication",
                 r"without (any )?authentication", r"hard-?coded (credential|password|secret|api key)",
                 r"认证绕过", r"身份验证绕过", r"обход\w* аутентификац", r"認証回避"),
    "authz": _rx(r"(improper|missing|incorrect|broken) (authori[sz]ation|access control)",
                 r"insecure direct object", r"\bidor\b", r"越权", r"权限绕过", r"неправильн\w+ (авторизац|разграничени)",
                 r"разграничени\w* доступа", r"контрол\w* доступа",
                 r"不適切なアクセス制御"),
    "crypto": _rx(r"weak (hash|cipher|encryption|cryptograph|random)", r"use of weak hash",
                  r"insufficient entropy", r"弱哈希", r"слаб\w+ (хеш|шифр)"),
    "info_disclosure": _rx(r"information disclosure", r"information leak", r"sensitive information",
                           r"exposure of (sensitive|private)", r"信息泄露", r"утечк\w+ (информац|данных)",
                           r"раскрыти\w+ (информац|данных)", r"情報漏えい", r"atteinte à la confidentialité"),
    "memory_safety": _rx(r"buffer overflow", r"out[- ]of[- ]bounds", r"use[- ]after[- ]free", r"null pointer",
                         r"heap overflow", r"memory corruption", r"integer overflow", r"缓冲区溢出", r"越界",
                         r"переполнени\w+ буфер", r"バッファオーバーフロー"),
    "dos_resource": _rx(r"denial of service", r"resource exhaustion", r"uncontrolled resource",
                        r"infinite loop", r"拒绝服务", r"отказ\w* в обслуживании", r"サービス運用妨害",
                        r"déni de service"),
    "config": _rx(r"insecure default", r"misconfigur", r"default configuration"),
}
# Consequence words: short explicit list, always low confidence; used when there
# is no CWE or only generic CWEs, and only when no mechanism is named.
WEAK_WEAKNESS_KEYWORDS = {
    "injection_code": _rx(r"remote code execution", r"arbitrary (python |javascript |js )?code",
                          r"\brce\b", r"代码执行", r"произвольн\w+ код", r"任意のコード",
                          r"exécution de code"),
    "authz": _rx(r"privilege escalation", r"elevation of privilege", r"权限提升", r"повышени\w+ привилег",
                 r"élévation de privilèges"),
}

# --- AI-mechanism keywords -----------------------------------------------------
_MODEL_ARTIFACT = _rx(r"\bmodels?\b", r"weights?\b", r"checkpoints?", r"tensors?", r"\bpickle", r"torch\.load",
                      r"joblib", r"safetensors", r"\.pt\b", r"\.pth\b", r"\bgguf\b", r"模型", r"модел")
_GENERATED_CODE_TOOL = _rx(r"execute_code", r"execute_python", r"run_code", r"code[_ ]interpreter",
                           r"python[_ ]tool", r"code execution tool")
AI_KEYWORDS = {
    "LLM01": _rx(r"prompt[- ]injection", r"jailbreak",
                 r"(llm|model|agent)s? acting on untrusted (input|content|data)", r"提示词?注入", r"инъекц\w+ (промпт|запрос\w* к модели)",
                 r"プロンプトインジェクション", r"injection de prompt", r"injection d.invite"),
    "LLM07": _rx(r"system prompt (leak|disclos|extract|expos)", r"(leak|disclos|extract|expos)\w* (the )?system prompt"),
    "LLM04": _rx(r"(data|dataset|training|model) poisoning", r"poisoned (training )?(data|dataset)",
                 r"backdoor(ed)? (model|attack|trigger)"),
    "LLM08": _rx(r"embedding inversion", r"vector (store|database) (poison|leak)", r"cross-tenant (embedding|vector)"),
    # The allowlist / approval must be about what the agent does (commands, tools,
    # actions, domains), not about who may talk to it (users, senders). A bare
    # "command allowlist" is left out: it often describes a fix, not an agent guardrail.
    # "keep channel and tool allowlists narrow" is hardening boilerplate, not a finding;
    # a domain allowlist counts only in a sentence about an agent.
    "LLM06": _rx(r"(exec(ution)?|tools?|actions?|system\.run|safebins|shell)[- ]?"
                 r"(allowlist(?!s narrow)|allow-always|approval)",
                 r"domains? allowlist[^.\n]*\bagents?\b", r"\bagents?\b[^.\n]*domains? allowlist",
                 r"allowlist\w* (commands?|tools?|actions?|domains?|executables?)",
                 r"exec (approval|revalidation)", r"excessive agency"),
    "LLM05": _rx(r"(llm|model|ai)[- ](generated|produced|written) (code|sql|command|output|html|markdown)",
                 r"output (of|from) the (llm|model)", r"(llm|model)[- ]output"),
    "LLM02": _rx(r"training data (extraction|leak)", r"memoriz\w+ (training )?data"),
    "LLM09": _rx(r"hallucinat", r"misinformation"),
    "adversarial_ml": _rx(r"adversarial (example|perturbation|attack|patch|robust)", r"evasion attack",
                          r"model (extraction|stealing|inversion)", r"membership inference"),
}
# The injected content makes the model / agent act (not only shown to the user).
_STEERS_ACTIONS = _rx(r"(execut|run|invok|call)\w* (\w+ ){0,3}(tools?|commands?|code|actions?)",
                      r"tool calls?", r"exfiltrat", r"on behalf of", r"commands executed by the agent")
# Product in config/agent_products.json (maintainer, after the measurement,
# 2026-12-13): a bypass of an approval / allowlist counts as an agent
# guardrail (LLM06) even when "agent" is not in the sentence - unless the
# allowlist is about who may talk to the agent (users, senders, channels).
_GUARDRAIL_BYPASS = _rx(r"(approval|allowlist|allow-list|whitelist)\w*( check| gat\w+| polic\w+)? (bypass|circumvent|evasion|mismatch|skip)",
                        r"(bypass|circumvent|evad|skip)\w* (\w+ ){0,3}(approval|allowlist|allow-list|whitelist)",
                        r"(without|no) (\w+ ){0,1}(user |human )?approval", r"auto-approv\w+")
# An allowlist of who may talk to the agent or of where content is fetched
# from (users, senders, channels, callers, hosts, URLs, media) is not a
# guardrail on the agent's own actions.
_NOT_AGENT_ALLOWLIST = _rx(r"\b(users?|senders?|dms?|groups?|channels?|members?|guilds?|chats?|contacts?|callers?|"
                           r"inbound|allowfrom|hosts?|urls?|domains?|media|origins?|ips?)\b",
                           r"whitelist_urls", r"allowhosts")


# ...except the domains / URLs the agent itself may navigate to (browser-use,
# maintainer 2026-12-13): that list bounds the agent's actions.
_AGENT_NAVIGATION = _rx(r"(llm|model|agent|ai)[- ](controlled|driven|initiated) (navigation|browsing|requests?)",
                        r"navigat\w* (of|by) the (agent|llm|model)", r"(agent|llm|model)'?s? (navigation|browsing)")


def _agent_guardrail_bypass(text):
    """First approval / allowlist bypass that bounds the agent's actions, or None."""
    navigation = _AGENT_NAVIGATION.search(text)
    for m in _GUARDRAIL_BYPASS.finditer(text):
        if re.search(r"allow-?list|whitelist", m.group(0), re.I) and not navigation and \
                _NOT_AGENT_ALLOWLIST.search(text[max(0, m.start() - 40):m.end() + 100]):
            continue
        return m.group(0)
    return None


# Tie-break between AI categories found in one text (MCP/agent rule: LLM01,
# then LLM05, then LLM06). ATLAS case studies keep the map's own priority.
AI_PRIORITY = ["LLM01", "LLM03", "LLM04", "LLM08", "LLM05", "LLM06", "LLM07", "LLM02", "LLM09", "LLM10",
               "adversarial_ml"]
# "token" alone is too often an auth / session token: only model-token wording.
_LLM10_TERMS = _rx(r"\binference\b", r"completions?\b", r"max_(new_)?tokens", r"number of (generated )?tokens",
                   r"tokens? (limit|budget|count)", r"generated tokens", r"\bgpu\b", r"context window",
                   r"generation request")
_UNTRUSTED_LOAD = _rx(r"untrusted control sphere", r"without integrity check", r"trust_remote_code",
                      r"(load|download)\w* (an? )?(untrusted|arbitrary|malicious|remote) model")


def _agent_product(product):
    """Normalised product name if it is in config/agent_products.json."""
    from core.agent_rules import _norm, agent_products
    p = _norm(product)
    return p if p and p in agent_products() else None


def _priority():
    return _load(CWE_MAP_PATH)["_priority"]


def _first_by(order, keys):
    return min(keys, key=lambda k: order.index(k) if k in order else len(order))


def row_text(row) -> str:
    return "\n".join(row.get(k) or "" for k in ("title", "description", "title_translated",
                                                 "description_translated"))


def _json_list(v):
    if v is None:
        return None
    if isinstance(v, list):
        return v
    try:
        out = json.loads(v)
        return out if isinstance(out, list) else None
    except ValueError:
        return None


def keyword_families(text) -> Tuple[List[str], List[str]]:
    strong = [f for f, rx in WEAKNESS_KEYWORDS.items() if rx.search(text)]
    weak = [f for f, rx in WEAK_WEAKNESS_KEYWORDS.items() if rx.search(text) and f not in strong]
    return strong, weak


def classify_weakness(row) -> Tuple[str, str, str, str]:
    """-> (weakness_class, method, confidence, reason)."""
    item_type, tid = row.get("item_type"), row.get("threat_id") or ""
    if item_type in ("research", "technique") or (item_type == "incident" and row.get("source") == "MITRE ATLAS"):
        return "not_applicable", "native", "high", f"{item_type}: not a flaw"
    if tid.startswith("MAL-"):
        return "supply_chain_malicious", "native", "high", "OpenSSF malicious-package record"
    text = row_text(row)
    cwes = _json_list(row.get("cwe_ids")) or []
    cmap = _load(CWE_MAP_PATH)["map"]
    order = _priority()
    if cwes and item_type != "tool":
        known = [(c, cmap[c]) for c in cwes if c in cmap]
        unknown_cwes = [c for c in cwes if c not in cmap]
        specific = [(c, e) for c, e in known if not e.get("generic")]
        if specific:
            classes = {e["class"] for _, e in specific}
            cls = _first_by(order, classes)
            caps = [e.get("confidence") for c, e in specific if e["class"] == cls and e.get("confidence")]
            conf = "medium" if (len(classes) > 1 or caps) else "high"
            if cls == "other" and conf == "high":
                conf = "medium"  # 'other' says the flaw is not named: never high confidence
            why = ", ".join(c for c, e in specific if e["class"] == cls)
            extra = f"; also {sorted(classes - {cls})}" if len(classes) > 1 else ""
            return cls, "cwe_map", conf, f"{why} -> {cls}{extra}"
        strong, weak = keyword_families(text)
        if strong:
            cls = _first_by(order, strong)
            return cls, "combined", "medium" if len(strong) == 1 else "low", \
                f"only generic CWE ({', '.join(cwes)}); text names {cls}"
        if weak:
            cls = _first_by(order, weak)
            return cls, "combined", "low", f"only generic CWE ({', '.join(cwes)}); text gives a consequence ({cls})"
        if known:
            cls = _first_by(order, {e["class"] for _, e in known})
            return cls, "cwe_map", "low", f"only generic CWE ({', '.join(c for c, _ in known)}) -> {cls}"
        return "other", "cwe_map", "low", f"CWE not in the table ({', '.join(unknown_cwes)})"
    strong, weak = keyword_families(text)
    if strong:
        cls = _first_by(order, strong)
        conf = "low" if (len(strong) > 1 or item_type == "tool") else "medium"
        return cls, "keywords", conf, f"no CWE; text names {cls}" + (f" (also {strong})" if len(strong) > 1 else "")
    if weak and item_type != "tool":
        cls = _first_by(order, weak)
        return cls, "keywords", "low", f"no CWE; text gives only a consequence ({cls})"
    if item_type == "tool":
        return "not_applicable", "native", "medium", "repository: no flaw named"
    return "unknown", "default", "low", "flaw with no CWE and no family named in the text"


def _atlas_category(tid) -> Optional[Tuple[str, str]]:
    amap = _load(ATLAS_MAP_PATH)
    key = tid[len("ATLAS-"):]
    if key in amap.get("case_studies", {}):
        e = amap["case_studies"][key]
        return e["ai_category"], f"ATLAS case study, from its procedure steps ({e.get('why', '')})"
    tech = amap["techniques"]
    k = key
    while k:
        if k in tech:
            return tech[k]["ai_category"], f"ATLAS {k}: {tech[k].get('why', '')}"
        k = k.rsplit(".", 1)[0] if k.count(".") > 1 else ""
    return None


def classify_ai(row, weakness_class) -> Tuple[str, str, str, str]:
    """-> (ai_category, method, confidence, reason)."""
    tid, source, item_type = row.get("threat_id") or "", row.get("source"), row.get("item_type")
    if source == "MITRE ATLAS":
        hit = _atlas_category(tid)
        if hit:
            return hit[0], "native", "high", hit[1]
        return "unknown", "default", "low", "ATLAS id missing from the map"
    text = row_text(row)
    hits = {c: rx.search(text).group(0) for c, rx in AI_KEYWORDS.items() if rx.search(text)}
    combined = {}
    if weakness_class == "supply_chain_malicious":
        combined["LLM03"] = "malicious package of an AI component"
    if weakness_class == "deserialization" and _MODEL_ARTIFACT.search(text):
        combined["LLM03"] = f"deserialization of a model artifact ({_MODEL_ARTIFACT.search(text).group(0)})"
    cwes = _json_list(row.get("cwe_ids")) or []
    if (_UNTRUSTED_LOAD.search(text) or {"CWE-829", "CWE-494"} & set(cwes)) and _MODEL_ARTIFACT.search(text):
        combined.setdefault("LLM03", "model loaded from an untrusted source")
    if re.search(r"sandbox|container|docker", text, re.I) and re.search(r"bypass|escape|host system", text, re.I) \
            and _GENERATED_CODE_TOOL.search(text):
        combined.setdefault("LLM05", f"sandbox of a code-execution tool ({_GENERATED_CODE_TOOL.search(text).group(0)})"
                                     " bypassed: bounds model-written code")
    if weakness_class == "dos_resource" and _LLM10_TERMS.search(text):
        combined.setdefault("LLM10", f"resource exhaustion on model serving ({_LLM10_TERMS.search(text).group(0)})")
    if "LLM06" in hits:
        hits["LLM06"] = f"{hits['LLM06']}: guardrail on agent actions"
    elif _agent_product(row.get("product")) and _agent_guardrail_bypass(text):
        hits["LLM06"] = (f"{_agent_guardrail_bypass(text)}: guardrail of an agent product "
                         f"({_agent_product(row.get('product'))})")
    allc = {**combined, **hits}
    # Injected content only displayed without escaping (no action of the model
    # named): improper output handling, LLM05 - not LLM01, and not LLM04/LLM08
    # when the poisoning is only the way the content got in (2026-12-13).
    injected = [c for c in ("LLM01", "LLM04", "LLM08") if c in allc]
    if injected and weakness_class == "xss" and not _STEERS_ACTIONS.search(text):
        allc["LLM05"] = f"injected content ({', '.join(allc.pop(c) for c in injected)}) displayed without escaping"
    if allc:
        cat = _first_by(AI_PRIORITY, allc)
        method = "combined" if cat in combined and cat not in hits else "keywords"
        conf = "medium" if len(allc) == 1 or cat == "LLM01" else "low"
        why = f"{cat}: {allc[cat]}; detected: {', '.join(sorted(set(allc) | set(hits)))}"
        return cat, method, conf, why
    if weakness_class in ("not_applicable",):
        return "unknown", "default", "low", "no AI mechanism named"
    if item_type == "technique":
        return "unknown", "default", "low", "technique with no AI mechanism named (AI as the attacker's tool?)"
    return "not_ai_specific", "default", "low", "flaw with no AI mechanism named in the text"


# --- product -------------------------------------------------------------------
_NA = {"", "n/a", "na", "unknown", "-", "*"}


def product_from_cpes(cpes) -> Optional[Tuple[str, str]]:
    """Most frequent (vendor, product) of the vulnerable CPEs; applications
    ('a') win over operating systems / hardware."""
    parsed = []
    for c in cpes or []:
        p = c.split(":")
        if len(p) > 4 and p[0] == "cpe" and p[4] not in _NA:
            parsed.append((p[2], p[3], p[4]))
    if not parsed:
        return None
    apps = [x for x in parsed if x[0] == "a"] or parsed
    (vendor, product), _ = Counter((v, pr) for _, v, pr in apps).most_common(1)[0]
    return vendor, product


def product_from_cna(record) -> Optional[Tuple[Optional[str], str]]:
    """First affected (vendor, product) of the CNA container of a CVE JSON 5 record."""
    cna = ((record or {}).get("containers") or {}).get("cna") or {}
    for a in cna.get("affected") or []:
        product = (a.get("product") or a.get("packageName") or "").strip()
        vendor = (a.get("vendor") or "").strip()
        if product.lower() not in _NA:
            return (vendor if vendor.lower() not in _NA else None), product
    return None


def product_from_row(row) -> Optional[Tuple[Optional[str], str, str]]:
    """Product found without the network: package (GHSA/OSV) or repository (GitHub).
    -> (vendor, product, product_source)."""
    if row.get("source") in ("GHSA", "OSV"):
        kw = _json_list(row.get("detection_keywords")) or []
        pkgs = sorted(k[4:] for k in kw if isinstance(k, str) and k.startswith("pkg:"))
        if pkgs:
            return None, pkgs[0], "package"
        m = re.match(r"Check affected versions of ([^\s,]+)", row.get("test_payload") or "")
        if m:
            return None, m.group(1), "package"
    if row.get("source") == "GitHub":
        m = re.match(r"https?://github\.com/([^/]+)/([^/#?]+)", row.get("url") or "")
        if m:
            return m.group(1), m.group(2), "repo"
    return None


def classify(row) -> Dict[str, str]:
    wc, wm, wconf, wwhy = classify_weakness(row)
    ac, am, aconf, awhy = classify_ai(row, wc)
    return {"weakness_class": wc, "weakness_method": wm, "weakness_confidence": wconf,
            "ai_category": ac, "ai_method": am, "ai_confidence": aconf,
            "classification_reason": f"weakness: {wwhy} | ai: {awhy}"}
