"""
CISA KEV enrichment of existing threat rows (Vague D1bis).

A row is "known exploited" when one of its CVE ids is in the KEV catalog.
Its CVE ids are: a CVE in threat_id (NVD-CVE-..., CVE-...), canonical_id
when it is a CVE, and every CVE in cve_aliases - so EUVD and GHSA/OSV rows
match through the CVE aliases they publish. Titles and descriptions are
never searched (they cite related CVEs).

Only kev_date_added / kev_ransomware_use are written. The catalog is
authoritative: a row whose CVE is no longer listed is reset to NULL -
except for a partial catalog (test collection, reset_missing=False).
Synthetic rows are never enriched.
"""

from typing import Dict, Iterable, List

from core.data_quality import CVE_RE, parse_aliases


def row_cve_ids(threat_id, canonical_id, cve_aliases) -> List[str]:
    ids = [m.upper() for m in CVE_RE.findall(threat_id or "")]
    if canonical_id and CVE_RE.fullmatch(canonical_id):
        ids.append(canonical_id.upper())
    ids += [a for a in parse_aliases(cve_aliases) if a.startswith("CVE-")]
    return list(dict.fromkeys(ids))


def enrich_kev(conn, entries: Iterable[Dict], reset_missing: bool = True) -> Dict:
    """Write KEV fields on matching rows; returns counts and the matches."""
    kev = {e["cve_id"].upper(): e for e in entries}
    rows = conn.execute("SELECT id, threat_id, canonical_id, cve_aliases, kev_date_added, "
                        "kev_ransomware_use FROM threats WHERE COALESCE(is_synthetic, 0) = 0").fetchall()
    changes, matches = [], []
    for rid, tid, can, aliases, cur_date, cur_rw in rows:
        hit = next((kev[c] for c in row_cve_ids(tid, can, aliases) if c in kev), None)
        if not hit and not reset_missing:
            continue
        new = (hit["date_added"], hit["ransomware_use"]) if hit else (None, None)
        if hit:
            matches.append({"id": rid, "threat_id": tid, "cve_id": hit["cve_id"]})
        if new != (cur_date, cur_rw):
            changes.append((*new, rid))
    conn.executemany("UPDATE threats SET kev_date_added = ?, kev_ransomware_use = ? WHERE id = ?", changes)
    return {"kev_entries": len(kev), "matched_rows": len(matches), "changed_rows": len(changes),
            "matches": matches}
