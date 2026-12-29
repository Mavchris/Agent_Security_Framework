"""
Shared data-quality rules for the threat catalog (Vague D1 part 2):
severity scale and provenance, canonical identifiers, duplicate linking,
publication dates, synthetic sources.

Used both by pipeline/process.py (new rows) and by
scripts/maintenance/migrate_data_quality_2026_12.py (existing rows), so
the two can never disagree.
"""

import json
import re
from typing import Iterable, List, Optional, Tuple

# "none" is the CVSS rating of a base score of exactly 0.0 (no impact), as
# NVD publishes it ("NONE"); it is never used without that score
# (coherent_severity). "unknown" = no usable severity.
SEVERITY_SCALE = ("critical", "high", "medium", "low", "none", "unknown")

# How a row's severity was produced. "cvss" and "vendor" are measurements
# (vendor = the publisher's own non-CVSS scale, e.g. CNVD, FSTEC);
# "estimated" is a heuristic unrelated to impact (GitHub stars, MITRE
# platform count); "default" a constant (ArXiv); "manual" hand-set values
# of synthetic sources; "unknown" nothing available; "not_applicable" the
# source rates nothing by design (MITRE ATLAS techniques and case studies);
# "cvss_computed" a CVSS base score WE computed from the vector the source
# publishes (OSV/GHSA give the vector, not the score) - a measurement, but
# ours, so a score published by NVD wins in a duplicate group.
SEVERITY_SOURCES = ("cvss", "vendor", "estimated", "default", "manual", "unknown",
                    "not_applicable", "cvss_computed")
MEASURED_SEVERITY_SOURCES = ("cvss", "vendor", "cvss_computed")

# Sources whose every record is synthetic / placeholder data; their rows carry
# is_synthetic = 1. Their modules were removed in v2: the rows stay, out of the view.
SYNTHETIC_SOURCES = ("Censys", "OpenCTI", "MISP")

# Description length kept by the scrapers and the pipeline. Was 1000
# (500 for GitHub/MITRE) until 2026-12: long NVD records lost the very
# sentence that made them match ("... LLM assistance was used"), so their
# relevance was judged on incomplete text.
MAX_DESCRIPTION_CHARS = 4000

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
GHSA_RE = re.compile(r"\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b", re.IGNORECASE)
_DAY_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})")


def severity_from_cvss(score) -> str:
    """CVSS v3/v4 base score -> scale, standard thresholds:
    9.0-10.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low,
    0.0 -> none (the CVSS "None" rating), missing / invalid -> unknown."""
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "unknown"
    if score >= 9.0:
        return "critical" if score <= 10.0 else "unknown"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score >= 0.1:
        return "low"
    return "none" if score == 0.0 else "unknown"


def normalize_severity(value) -> str:
    """Any label -> one of SEVERITY_SCALE ("moderate" -> medium, "important" -> high)."""
    v = str(value or "").strip().lower()
    aliases = {"moderate": "medium", "important": "high", "": "unknown"}
    v = aliases.get(v, v)
    return v if v in SEVERITY_SCALE else "unknown"


def coherent_severity(severity, severity_source, cvss_score):
    """(severity, severity_source) made consistent with the score:
    - "none" only with a CVSS score of exactly 0.0 (otherwise "unknown");
    - a cvss / cvss_computed source needs a score or a severity: with neither,
      the source is "unknown"."""
    if severity == "none" and cvss_score != 0.0:
        severity = "unknown"
    if severity_source in ("cvss", "cvss_computed") and cvss_score is None and severity == "unknown":
        severity_source = "unknown"
    return severity, severity_source


def parse_cvss_score(value) -> Optional[float]:
    """A CVSS base score as float in [0, 10], or None: never a text, NaN or a
    bool (True would otherwise read as 1.0)."""
    if isinstance(value, bool):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0.0 <= score <= 10.0 else None


def published_day(value) -> Tuple[Optional[str], Optional[str]]:
    """'2026-08-19...' -> ('2026-08-19', 'day'); anything else -> (None, None)."""
    m = _DAY_RE.match(str(value or "").strip())
    if not m:
        return None, None
    year, month, day = (int(x) for x in m.groups())
    if not (1990 <= year <= 2100 and 1 <= month <= 12 and 1 <= day <= 31):
        return None, None
    return f"{year:04d}-{month:02d}-{day:02d}", "day"


PUBLISHED_PRECISIONS = ("day", "month", "year")


def published_with_precision(value, granularity=None) -> Tuple[Optional[str], Optional[str]]:
    """published_day() plus a source-given granularity: ATLAS case studies
    publish '2020-01-01' with incident-date-granularity YEAR - the date is
    stored as given and published_precision says only the year is known."""
    day, precision = published_day(value)
    if day and granularity in PUBLISHED_PRECISIONS:
        precision = granularity
    if not day and granularity == "unknown":
        return None, "unknown"      # the source's own date was rejected as wrong
    return day, precision


_ARXIV_NEW_ID = re.compile(r"^ARX-(\d{2})(\d{2})\.\d{4,5}(v\d+)?$")


def arxiv_published_month(threat_id) -> Tuple[Optional[str], Optional[str]]:
    """New-style arXiv ids encode the submission year and month (YYMM.NNNNN,
    scheme in use since April 2007): 'ARX-2412.02323v2' -> ('2024-12-01',
    'month'). The day is NOT known - published_precision says so."""
    m = _ARXIV_NEW_ID.match(str(threat_id or ""))
    if not m:
        return None, None
    yy, mm = int(m.group(1)), int(m.group(2))
    year = 2000 + yy
    if not (1 <= mm <= 12) or (year, mm) < (2007, 4):
        return None, None
    return f"{year:04d}-{mm:02d}-01", "month"


def parse_aliases(value) -> List[str]:
    """cve_aliases as stored (JSON list) or given (list / newline string)
    -> upper-cased CVE and GHSA ids, order kept, deduplicated."""
    if value is None:
        return []
    if isinstance(value, str):
        try:
            loaded = json.loads(value)
            items = loaded if isinstance(loaded, list) else [value]
        except ValueError:
            items = value.split("\n")
    else:
        items = list(value)
    out = []
    for item in items:
        for ident in CVE_RE.findall(str(item)) + GHSA_RE.findall(str(item)):
            ident = ident.upper() if ident.upper().startswith("CVE") else "GHSA" + ident[4:].lower()
            if ident not in out:
                out.append(ident)
    return out


def canonical_id(threat_id, aliases: Iterable[str] = (), title=None) -> Optional[str]:
    """The record's main public identifier, used to link duplicates.

    Precise on purpose - descriptions are NOT searched (they often cite
    other, related CVEs):
      1. a CVE in the threat_id itself (CVE-..., NVD-CVE-...)
      2. a title that starts with a CVE id ("CVE-2026-1111: ...")
      3. exactly one CVE among the aliases (several -> ambiguous, skipped)
      4. otherwise a GHSA id from threat_id or aliases
    """
    m = CVE_RE.search(str(threat_id or ""))
    if m:
        return m.group(0).upper()
    t = re.match(r"^\s*(CVE-\d{4}-\d{4,})\b", str(title or ""), re.IGNORECASE)
    if t:
        return t.group(1).upper()
    alias_list = parse_aliases(aliases)
    cves = [a for a in alias_list if a.startswith("CVE-")]
    if len(cves) == 1:
        return cves[0]
    if cves:
        return None
    g = GHSA_RE.search(str(threat_id or ""))
    if g:
        return "GHSA" + g.group(0)[4:].lower()
    ghsas = [a for a in alias_list if a.startswith("GHSA")]
    return ghsas[0] if len(ghsas) == 1 else None


def reference_order_key(row):
    """Which row of a duplicate group is the reference (documented rule).

    1. An AI-relevant row (ai_relevant = 1) always comes before one that is
       not: the default view shows only the reference of a group and only
       relevant rows, so a non-relevant reference would hide a relevant
       vulnerability (rule added 2026-12-24, after an EUVD reload hid 38).
    2. Then a row marked in CISA KEV (kev_date_added) before one that is
       not, so that the KEV mark stays visible.
    3. Then, as before: a row with a CVSS score, then a CVSS-derived severity
       published by the source (NVD...), then a score we computed from a
       published vector (OSV), then a vendor rating, then the earliest
       inserted (lowest id)."""
    relevant = row.get("ai_relevant") == 1
    kev = row.get("kev_date_added") is not None
    has_score = row.get("cvss_score") is not None
    source_rank = {"cvss": 0, "cvss_computed": 1, "vendor": 2}.get(row.get("severity_source"), 3)
    return (0 if relevant else 1, 0 if kev else 1, 0 if has_score else 1, source_rank, row["id"])


def link_duplicates(conn) -> dict:
    """Recompute duplicate_of for every row from canonical_id. Idempotent,
    never deletes: the reference row of each group gets NULL, the others
    point to it. Synthetic rows are left out of linking. Returns counts."""
    conn.row_factory = None
    have = {r[1] for r in conn.execute("PRAGMA table_info(threats)")}
    # ai_relevant / kev_date_added: absent from a few minimal test schemas
    optional = ", ".join(c if c in have else "NULL" for c in ("ai_relevant", "kev_date_added"))
    rows = conn.execute(
        "SELECT id, canonical_id, cvss_score, severity_source, duplicate_of, "
        f"COALESCE(is_synthetic, 0), {optional} FROM threats"
    ).fetchall()
    groups = {}
    current = {}
    for rid, cid, score, sev_src, dup_of, synthetic, relevant, kev in rows:
        current[rid] = dup_of
        if cid and not synthetic:
            groups.setdefault(cid, []).append(
                {"id": rid, "cvss_score": score, "severity_source": sev_src,
                 "ai_relevant": relevant, "kev_date_added": kev})
    target = {rid: None for rid in current}
    linked_groups = 0
    for members in groups.values():
        if len(members) < 2:
            continue
        linked_groups += 1
        ref = min(members, key=reference_order_key)["id"]
        for m in members:
            if m["id"] != ref:
                target[m["id"]] = ref
    changes = [(t, rid) for rid, t in target.items() if current[rid] != t]
    conn.executemany("UPDATE threats SET duplicate_of = ? WHERE id = ?", changes)
    # the reference shows the most precise AI / agent category of its group (2026-12-24)
    from core.group_classification import apply_group_classification
    return {
        "groups": linked_groups,
        "linked_rows": sum(1 for t in target.values() if t is not None),
        "changed": len(changes),
        "group_classification": apply_group_classification(conn),
    }


# Columns added in Vague D1 part 2 (idempotent ALTERs).
NEW_COLUMNS = [
    ("cvss_score", "REAL"),
    ("severity_source", "TEXT"),
    ("published_at", "TEXT"),
    ("published_precision", "TEXT"),
    ("canonical_id", "TEXT"),
    ("cve_aliases", "TEXT"),
    ("duplicate_of", "INTEGER"),
    ("is_synthetic", "BOOLEAN DEFAULT 0"),
    ("relevance_reason", "TEXT"),  # Vague D1 part 3: why ai_relevant is what it is
    # Vague D1bis: CISA Known Exploited Vulnerabilities enrichment (core/kev.py)
    ("kev_date_added", "TEXT"),       # date CISA added the CVE to KEV; NULL = not in KEV
    ("kev_ransomware_use", "TEXT"),   # KEV knownRansomwareCampaignUse: "Known" / "Unknown"
    # JSON list of row markers (RECORD_FLAGS); rows are marked, never deleted.
    ("record_flags", "TEXT"),
    # OSV/GHSA severity as published: the CVSS vector (score computed from it,
    # severity_source "cvss_computed") and the database's own label (GHSA
    # LOW / MODERATE / HIGH / CRITICAL).
    ("cvss_vector", "TEXT"),
    ("severity_label", "TEXT"),
    # What kind of item a row is (ITEM_TYPES) - filters and severity
    # statistics depend on it: only vulnerabilities carry a CVSS-like severity.
    ("item_type", "TEXT"),
    # Vague D1 part 4 (classification on two axes, level 1 - no LLM):
    # CWE ids as published (JSON list, NVD-CWE-noinfo/Other dropped; [] =
    # looked up, none published), the weakness family and the AI mechanism,
    # the affected product, and per-axis provenance with one shared reason.
    ("cwe_ids", "TEXT"),
    ("weakness_class", "TEXT"),
    ("ai_category", "TEXT"),
    ("product", "TEXT"),
    ("vendor", "TEXT"),
    ("product_source", "TEXT"),
    ("weakness_method", "TEXT"),
    ("weakness_confidence", "TEXT"),
    ("ai_method", "TEXT"),
    ("ai_confidence", "TEXT"),
    ("classification_reason", "TEXT"),
    # Agent category (OWASP Top 10 for Agentic Applications 2026,
    # core.agent_rules): ASI01..ASI10, not_agent_specific, not_applicable,
    # unknown; method (ai_map, keywords, default, manual), confidence, reason.
    ("asi_category", "TEXT"),
    ("asi_method", "TEXT"),
    ("asi_confidence", "TEXT"),
    ("asi_reason", "TEXT"),
    # Vague E step 2 (core.advisory_updates): the advisory's status at its
    # source ('published', 'rejected', 'withdrawn'; NULL = never checked) and
    # the source's last modification time. Rejected and withdrawn advisories
    # are kept, marked, and left out of the default view (core.views).
    ("advisory_status", "TEXT"),
    ("source_modified_at", "TEXT"),
    # The classification a duplicate group shows (core.group_classification,
    # 2026-12-24): when the reference takes a member's more precise AI or
    # agent category (method 'group'), the threat_id of that member.
    ("ai_origin", "TEXT"),
    ("asi_origin", "TEXT"),
]

WEAKNESS_CLASSES = ("injection_code", "injection_command", "injection_sql", "xss", "ssrf", "path_traversal",
                    "deserialization", "authn", "authz", "info_disclosure", "memory_safety", "dos_resource",
                    "crypto", "config", "supply_chain_malicious", "csrf", "race_condition", "other",
                    # not_applicable: the row is not a flaw (ATLAS/ATT&CK technique or case
                    # study, paper, repository); unknown: a flaw with no usable CWE.
                    "not_applicable", "unknown")
AI_CATEGORIES = tuple(f"LLM{i:02d}" for i in range(1, 11)) + ("adversarial_ml", "not_ai_specific", "unknown")
CLASSIFICATION_METHODS = ("native", "cwe_map", "keywords", "combined", "manual", "default",
                          "group")  # group: taken from a duplicate (core.group_classification)
CLASSIFICATION_CONFIDENCES = ("high", "medium", "low")
PRODUCT_SOURCES = ("cpe", "cna", "package", "repo")


def real_cwe_ids(values) -> list:
    """Sorted, de-duplicated 'CWE-<n>' ids; NVD placeholders such as
    NVD-CWE-noinfo / NVD-CWE-Other are not weaknesses and are dropped."""
    import re
    return sorted({v.strip() for v in values or [] if isinstance(v, str) and re.fullmatch(r"CWE-\d+", v.strip())},
                  key=lambda c: int(c[4:]))

ITEM_TYPES = ("vulnerability", "research", "tool", "technique", "incident", "placeholder")
_PLACEHOLDER_SOURCES = ("Censys", "OpenCTI", "MISP")
_VULNERABILITY_SOURCES = ("CVE", "NVD", "EUVD", "CNVD", "FSTEC", "JVN", "CERT-FR", "GHSA", "OSV")


def item_type_for(source, threat_id=None) -> Optional[str]:
    """Default item_type of a row from its source and id. "placeholder" for
    the synthetic placeholder sources (Censys, OpenCTI, MISP), which are not
    real items of any kind; None for an unknown source."""
    tid = str(threat_id or "")
    if source == "OSV" and tid.startswith("MAL-"):
        return "incident"            # OpenSSF report of a malicious package release
    if source in _VULNERABILITY_SOURCES:
        return "vulnerability"
    if source == "MITRE ATLAS":
        return "incident" if tid.startswith("ATLAS-AML.CS") else "technique"
    if source == "MITRE ATT&CK":
        return "technique"
    if source == "ArXiv":
        return "research"
    if source == "GitHub":
        return "tool"
    if source in _PLACEHOLDER_SOURCES:
        return "placeholder"         # synthetic feed, not a real item (2026-12-12)
    return None

# Known row markers (record_flags):
#   source_unavailable - the record no longer exists at its source
#                        (GitHub repository deleted or made private);
#   role_review        - relevant by the rule, but AI may be the attacker's
#                        tool rather than the target: known limit, to review;
#   no_cve_reference   - relevant row with no CVE to link it to another source;
#   source_disabled    - the source is no longer collected (rows kept,
#                        excluded from the default views);
#   relevance_review   - marked AI-relevant but found off-topic on reading
#                        (relevance false positive): to review, not deleted.
#   cve_alias_rejected - the CVE given as an alias of this advisory was
#                        rejected by the CVE Program with no replacement
#                        CVE named; the advisory itself is still published
#                        and its own ranges stay usable (2026-12-24).
RECORD_FLAGS = ("source_unavailable", "role_review", "no_cve_reference", "source_disabled", "relevance_review",
                "cve_alias_rejected")


# Sources no longer collected (their rows stay, marked source_disabled).
DISABLED_SOURCES = {
    "MITRE ATT&CK": "replaced by MITRE ATLAS on 2026-12-11: generalist (1 of 51 rows AI-relevant)",
    # CIRCL Vulnerability-Lookup sub-sources (maintainer decision 2026-12-27): off by default until their
    # reuse terms are checked; the CIRCL scraper skips them, --include-disabled collects them again.
    "CNVD": "licence not verified (2026-12-27): off by default until its reuse terms are checked",
    "FSTEC": "licence not verified (2026-12-27): off by default until its reuse terms are checked",
    # Maintainer decision 2026-12-27: « aucune ligne pertinente dans la vue ; la citation demande une
    # notification à JVN, non faite ».
    "JVN": "no relevant row in the default view; quoting requires a notice to JVN, not given (2026-12-27)",
}

# Real rows from a source still in use. The default view of the dashboards,
# the API and the scanner (core.views.default_view, Vague D1 part 5) adds
# "AI-relevant" and "not a linked duplicate" to it.
DEFAULT_VIEW_SQL = ("COALESCE(is_synthetic, 0) = 0 "
                    "AND COALESCE(record_flags, '') NOT LIKE '%\"source_disabled\"%'")


def add_flag(current, flag) -> str:
    """record_flags as stored (JSON list or NULL) + flag -> JSON list, no duplicate."""
    if flag not in RECORD_FLAGS:
        raise ValueError(f"unknown record flag {flag!r}")
    flags = json.loads(current) if current else []
    if flag not in flags:
        flags.append(flag)
    return json.dumps(flags)


def ensure_columns(conn) -> List[str]:
    """Add the NEW_COLUMNS that are missing; returns the names added."""
    existing = {r[1] for r in conn.execute("PRAGMA table_info(threats)")}
    added = []
    for name, coltype in NEW_COLUMNS:
        if name not in existing:
            conn.execute(f"ALTER TABLE threats ADD COLUMN {name} {coltype}")
            added.append(name)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_threats_canonical_id ON threats(canonical_id)")
    return added
