"""
Updates of advisories already stored (Vague E, step 2).

Until now the pipeline skipped a threat already present, so a fixed
version, a CVSS score, a CPE or a CWE published later was lost. Here, a
fresh record of the source (NVD: collected by lastModStartDate /
lastModEndDate; OSV: its `modified` field) is compared with the stored row:

  - changed fields: CVSS score, vector, label and severity; CWE ids; the
    advisory status (NVD vulnStatus "Rejected", CVE record state
    REJECTED, OSV `withdrawn`); the source's modification time;
  - a value is never erased by an empty one (a record with no CVSS does not
    remove a stored score); the status is the exception;
  - when a field used by the classification changes (the CWE ids), the row
    is classified again by the same rules as at collection time - never a
    row whose classification is manual (weakness_method / ai_method /
    asi_method 'manual');
  - a rejected or withdrawn advisory is never deleted: it is marked
    (advisory_status), excluded from the default view and from the
    "affecte" verdict;
  - every change is logged before / after.

Ranges (affected_ranges) of the updated record are reloaded by
core.affected_ranges (INSERT OR IGNORE by key): a range the source no longer
publishes is reported, not deleted.

Schema: two columns, advisory_status ('published', 'rejected',
'withdrawn'; NULL = never checked) and source_modified_at - in
core.data_quality.NEW_COLUMNS since the maintainer approved them
(2026-12-24); ensure_advisory_columns() adds them to an older database.

A rejected CVE given as an alias of a still published advisory (a GHSA
whose CVE was rejected, 2026-12-24): the rejection's reason is read
(designated_cve). When it names another CVE (the record's replacedBy, or
"ConsultIDs: CVE-..." / "duplicate of CVE-..." in the reason), that CVE
replaces the alias and the row's canonical_id is recomputed, so duplicates
are linked again; otherwise the row keeps its alias and is marked
cve_alias_rejected (record_flags), shown on its card. The advisory stays in
the default view and its own ranges stay usable.
"""

import json
import re
from typing import Dict, Iterable, Optional

from core.data_quality import add_flag, canonical_id, coherent_severity, parse_aliases, real_cwe_ids

ADVISORY_COLUMNS = (("advisory_status", "TEXT"), ("source_modified_at", "TEXT"))
STATUSES = ("published", "rejected", "withdrawn")
EXCLUDED_STATUSES = ("rejected", "withdrawn")
UPDATABLE = ("cvss_score", "cvss_vector", "severity_label", "severity", "severity_source", "cwe_ids",
             "advisory_status", "source_modified_at")
RECLASSIFY_ON = ("cwe_ids",)


_CVE = r"CVE-\d{4}-\d{4,}"
_DESIGNATING = (re.compile(rf"ConsultIDs?:\s*({_CVE})", re.IGNORECASE),
                re.compile(rf"duplicate of\s+({_CVE})", re.IGNORECASE),
                re.compile(rf"reference\s+({_CVE})\s+instead", re.IGNORECASE))


def is_rejected_cna(rec: Optional[dict]) -> bool:
    return bool(rec) and ((rec.get("cveMetadata") or {}).get("state") or "").upper() == "REJECTED"


def rejection_reasons(rec: dict) -> Optional[list]:
    """The rejection's reasons as published (None: not in this copy of the record)."""
    cna = ((rec.get("containers") or {}).get("cna")) or {}
    if "rejectedReasons" not in cna:
        return None
    return [r.get("value") or "" for r in cna.get("rejectedReasons") or []]


def designated_cve(rec: dict) -> Optional[str]:
    """The other CVE a rejected CVE record points to, or None. replacedBy
    first (structured), then the reason's text ("ConsultIDs: CVE-...",
    "duplicate of CVE-...", "reference CVE-... instead"). Two different
    CVEs named: None (ambiguous - the row is marked, never guessed)."""
    own = ((rec.get("cveMetadata") or {}).get("cveId") or "").upper()
    cna = ((rec.get("containers") or {}).get("cna")) or {}
    found = {c.upper() for c in cna.get("replacedBy") or [] if re.fullmatch(_CVE, c or "", re.IGNORECASE)}
    if not found:
        for text in rejection_reasons(rec) or []:
            for pattern in _DESIGNATING:
                found |= {m.upper() for m in pattern.findall(text)}
    found.discard(own)
    return found.pop() if len(found) == 1 else None


def rejected_alias_changes(row: Dict, rejected: Dict[str, dict]) -> Dict:
    """{column: (before, after)} for a row whose CVE aliases include a
    rejected CVE (rejected: {CVE id: its CVE record}). Empty when there is
    none, or when a rejection's reason is not in the record (nothing guessed)."""
    aliases = parse_aliases(row.get("cve_aliases"))
    hit = [a for a in aliases if a in rejected]
    if not hit or any(rejection_reasons(rejected[a]) is None for a in hit):
        return {}
    new_aliases, flag = list(aliases), False
    for cve in hit:
        target = designated_cve(rejected[cve])
        if target:
            new_aliases = [target if a == cve else a for a in new_aliases]
        else:
            flag = True
    new_aliases = list(dict.fromkeys(new_aliases))
    out = {}
    if new_aliases != aliases:
        out["cve_aliases"] = (row.get("cve_aliases"), json.dumps(new_aliases))
        new_canonical = canonical_id(row["threat_id"], new_aliases, row.get("title"))
        if new_canonical != row.get("canonical_id"):
            out["canonical_id"] = (row.get("canonical_id"), new_canonical)
    if flag:
        flags = add_flag(row.get("record_flags"), "cve_alias_rejected")
        if flags != row.get("record_flags"):
            out["record_flags"] = (row.get("record_flags"), flags)
    return out


def ensure_advisory_columns(conn) -> list:
    have = {r[1] for r in conn.execute("PRAGMA table_info(threats)")}
    added = []
    for name, typ in ADVISORY_COLUMNS:
        if name not in have:
            conn.execute(f"ALTER TABLE threats ADD COLUMN {name} {typ}")
            added.append(name)
    return added


def fresh_from_nvd(cve: dict) -> Dict:
    """Fields of a stored NVD row, from a fresh NVD record ('cve' object)."""
    from scrapers.nvd_scraper import NVDScraper
    score, severity = NVDScraper._cvss(cve)
    vector, label = NVDScraper._vector_and_label(cve)
    status = "rejected" if (cve.get("vulnStatus") or "").lower() == "rejected" else "published"
    cwes = real_cwe_ids(d.get("value") for w in cve.get("weaknesses") or [] for d in w.get("description") or [])
    out = {"advisory_status": status, "source_modified_at": cve.get("lastModified"),
           "cwe_ids": json.dumps(cwes) if cwes else None}
    if score is not None:
        sev, src = coherent_severity(severity, "cvss", score)
        out.update(cvss_score=score, severity=sev, severity_source=src, cvss_vector=vector, severity_label=label)
    return out


def fresh_from_osv(rec: dict) -> Dict:
    """Fields of a stored OSV row (GHSA, PYSEC...), from a fresh OSV record."""
    from scrapers.osv_scraper import compute_cvss, pick_vector
    out = {"advisory_status": "withdrawn" if rec.get("withdrawn") else "published",
           "source_modified_at": rec.get("modified")}
    cwes = real_cwe_ids((rec.get("database_specific") or {}).get("cwe_ids") or [])
    out["cwe_ids"] = json.dumps(cwes) if cwes else None
    vector = pick_vector(rec)
    if vector:
        score, sev = compute_cvss(vector)
        if score is not None:
            out.update(cvss_vector=vector, cvss_score=score, severity=sev, severity_source="cvss_computed")
    return out


def changes(row: Dict, fresh: Dict) -> Dict:
    """{column: (before, after)} - never erases a value with an empty one,
    except the status."""
    out = {}
    for col in UPDATABLE:
        if col not in fresh:
            continue
        new, old = fresh[col], row.get(col)
        if new is None and col != "advisory_status":
            continue
        if col == "cwe_ids" and old and new and sorted(json.loads(old)) == sorted(json.loads(new)):
            continue
        if col == "cvss_score" and old is not None and new is not None and abs(float(old) - float(new)) < 1e-9:
            continue
        if new != old:
            out[col] = (old, new)
    return out


def apply(conn, row: Dict, diff: Dict) -> Optional[Dict]:
    """Write one row's changes (caller commits). -> log entry, or None.
    Reclassifies when a classification input changed, never a manual one."""
    if not diff:
        return None
    sets = ", ".join(f"{c} = ?" for c in diff)
    conn.execute(f"UPDATE threats SET {sets} WHERE id = ?", tuple(v[1] for v in diff.values()) + (row["id"],))
    entry = {"threat_id": row["threat_id"], "changes": {c: {"before": b, "after": a} for c, (b, a) in diff.items()}}
    if any(c in diff for c in RECLASSIFY_ON):
        entry["reclassified"] = reclassify(conn, {**row, **{c: v[1] for c, v in diff.items()}})
    return entry


def reclassify(conn, row: Dict) -> Dict:
    from core.agent_rules import ASI_COLUMNS, classify_asi
    from core.classification_rules import classify
    from core.enrichment import CLASS_COLUMNS
    done = {}
    if row.get("weakness_method") != "manual" and row.get("ai_method") != "manual":
        c = classify(row)
        before = {k: row.get(k) for k in ("weakness_class", "ai_category")}
        # a value taken from the duplicate group stays: core.group_classification owns it
        cols = [k for k in CLASS_COLUMNS if not (row.get("ai_method") == "group" and k.startswith("ai_"))]
        conn.execute(f"UPDATE threats SET {', '.join(k + ' = ?' for k in cols)} WHERE id = ? "
                     "AND COALESCE(weakness_method, '') != 'manual' AND COALESCE(ai_method, '') != 'manual'",
                     tuple(c[k] for k in cols) + (row["id"],))
        row.update({k: c[k] for k in cols})
        done["axes"] = {"before": before, "after": {k: c[k] for k in ("weakness_class", "ai_category")}}
    else:
        done["axes"] = "manual: left as is"
    if row.get("asi_method") not in ("manual", "group"):
        a = classify_asi(row)
        conn.execute(f"UPDATE threats SET {', '.join(k + ' = ?' for k in ASI_COLUMNS)} WHERE id = ? "
                     "AND COALESCE(asi_method, '') != 'manual'", tuple(a[k] for k in ASI_COLUMNS) + (row["id"],))
        done["asi"] = {"before": row.get("asi_category"), "after": a["asi_category"]}
    else:
        done["asi"] = "manual: left as is"
    return done
