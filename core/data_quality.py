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

SEVERITY_SCALE = ("critical", "high", "medium", "low", "unknown")

# How a row's severity was produced. "cvss" and "vendor" are measurements
# (vendor = the publisher's own non-CVSS scale, e.g. CNVD, FSTEC);
# "estimated" is a heuristic unrelated to impact (GitHub stars, MITRE
# platform count); "default" a constant (ArXiv); "manual" hand-set values
# of synthetic sources; "unknown" nothing available.
SEVERITY_SOURCES = ("cvss", "vendor", "estimated", "default", "manual", "unknown")
MEASURED_SEVERITY_SOURCES = ("cvss", "vendor")

# Sources whose every record is synthetic / placeholder data: they only run
# with --include-synthetic and their rows carry is_synthetic = 1.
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
    0.0 / missing / invalid -> unknown (0.0 is CVSS "none")."""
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
    return "unknown"


def normalize_severity(value) -> str:
    """Any label -> one of SEVERITY_SCALE ("moderate" -> medium, "important" -> high)."""
    v = str(value or "").strip().lower()
    aliases = {"moderate": "medium", "important": "high", "none": "unknown", "": "unknown"}
    v = aliases.get(v, v)
    return v if v in SEVERITY_SCALE else "unknown"


def parse_cvss_score(value) -> Optional[float]:
    """A CVSS base score as float in [0, 10], or None."""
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
    """Which row of a duplicate group is the reference (documented rule):
    a row with a CVSS score first, then a CVSS-derived severity, then a
    vendor rating, then the earliest inserted (lowest id)."""
    has_score = row.get("cvss_score") is not None
    source_rank = {"cvss": 0, "vendor": 1}.get(row.get("severity_source"), 2)
    return (0 if has_score else 1, source_rank, row["id"])


def link_duplicates(conn) -> dict:
    """Recompute duplicate_of for every row from canonical_id. Idempotent,
    never deletes: the reference row of each group gets NULL, the others
    point to it. Synthetic rows are left out of linking. Returns counts."""
    conn.row_factory = None
    rows = conn.execute(
        "SELECT id, canonical_id, cvss_score, severity_source, duplicate_of, "
        "COALESCE(is_synthetic, 0) FROM threats"
    ).fetchall()
    groups = {}
    current = {}
    for rid, cid, score, sev_src, dup_of, synthetic in rows:
        current[rid] = dup_of
        if cid and not synthetic:
            groups.setdefault(cid, []).append(
                {"id": rid, "cvss_score": score, "severity_source": sev_src})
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
    return {
        "groups": linked_groups,
        "linked_rows": sum(1 for t in target.values() if t is not None),
        "changed": len(changes),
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
]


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
