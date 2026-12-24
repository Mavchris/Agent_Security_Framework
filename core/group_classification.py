"""
The classification a duplicate group shows (rule added 2026-12-24).

The default view shows one row per duplicate group, its reference
(core.data_quality.reference_order_key: relevance, KEV, CVSS). Two records
of the same CVE are often classified differently: a GHSA advisory names
prompt injection (LLM01), its EUVD twin carries only a CWE and stays
"not_ai_specific". Since the reference is chosen for its score, not for
its classification, the group would show the less precise one.

Rule: the reference row shows the most precise classification of its group,
on the two AI axes - the OWASP LLM category (ai_category) and the agent
risk (asi_category) - with the row it comes from:

  - "more precise" means a specific value (LLM01..LLM10, adversarial_ml;
    ASI01..ASI10) where the reference has a generic one (not_ai_specific /
    unknown; not_agent_specific / not_applicable / unknown). Two specific
    values are never traded: the reference keeps its own;
  - among the members with a specific value: the highest confidence, then
    the method (manual, source data, CWE table, combined rules, keywords,
    default), then the earliest row;
  - the reference then carries the member's value and confidence, method
    'group' and the member's threat_id in ai_origin / asi_origin. Its own
    reason text stays (the card shows where the value comes from);
  - a reference classified by hand (method 'manual') is never changed;
  - the row's own classification is not lost: it is what the rules give
    for it (classify / classify_asi), and it is written back as soon as
    the row stops being a reference or its group no longer has a more
    precise value.

Run at the end of every duplicate linking (core.data_quality.
link_duplicates), so the pipeline and the maintenance scripts apply it in
the same transaction. Weakness classes are not concerned.
"""

from typing import Dict, List, Optional

AI_SPECIFIC = tuple(f"LLM{i:02d}" for i in range(1, 11)) + ("adversarial_ml",)
_CONF = {"high": 0, "medium": 1, "low": 2}
_METHOD = {"manual": 0, "native": 1, "cwe_map": 2, "ai_map": 2, "combined": 3, "keywords": 4, "default": 5}
GROUP_METHOD = "group"

AXES = {
    "ai": {"value": "ai_category", "method": "ai_method", "confidence": "ai_confidence", "origin": "ai_origin"},
    "asi": {"value": "asi_category", "method": "asi_method", "confidence": "asi_confidence", "origin": "asi_origin"},
}


def rank(axis: str, value: Optional[str]) -> int:
    """0: a specific value; higher: more generic."""
    if axis == "ai":
        return 0 if value in AI_SPECIFIC else (1 if value == "not_ai_specific" else 2)
    if value and value.startswith("ASI"):
        return 0
    return {"not_agent_specific": 1, "not_applicable": 2}.get(value, 3)


def own_classification(row: Dict) -> Dict:
    """The row's own values on both axes: as stored, or what the rules give
    when the stored value was taken from the group."""
    out = {}
    ai = AXES["ai"]
    if row.get(ai["method"]) == GROUP_METHOD:
        from core.classification_rules import classify
        c = classify(row)
        out["ai"] = {"value": c["ai_category"], "method": c["ai_method"], "confidence": c["ai_confidence"]}
    else:
        out["ai"] = {"value": row.get(ai["value"]), "method": row.get(ai["method"]),
                     "confidence": row.get(ai["confidence"])}
    asi = AXES["asi"]
    if row.get(asi["method"]) == GROUP_METHOD:
        from core.agent_rules import classify_asi
        c = classify_asi({**row, "ai_category": out["ai"]["value"], "ai_method": out["ai"]["method"],
                          "ai_confidence": out["ai"]["confidence"]})
        out["asi"] = {"value": c["asi_category"], "method": c["asi_method"], "confidence": c["asi_confidence"]}
    else:
        out["asi"] = {"value": row.get(asi["value"]), "method": row.get(asi["method"]),
                      "confidence": row.get(asi["confidence"])}
    return out


def _key(axis, own, row, is_ref):
    return (rank(axis, own["value"]), _CONF.get(own["confidence"], 3), _METHOD.get(own["method"], 6),
            0 if is_ref else 1, row["id"])


def decide(axis: str, ref: Dict, members: List[Dict], owns: Dict[int, Dict]) -> Dict:
    """Values the reference must carry on one axis: its own, or a member's (method 'group', origin)."""
    mine = owns[ref["id"]][axis]
    own_values = {"value": mine["value"], "method": mine["method"], "confidence": mine["confidence"], "origin": None}
    if mine["method"] == "manual":
        return own_values
    best = min(members, key=lambda m: _key(axis, owns[m["id"]][axis], m, m["id"] == ref["id"]))
    theirs = owns[best["id"]][axis]
    if best["id"] == ref["id"] or rank(axis, theirs["value"]) != 0 or rank(axis, mine["value"]) == 0:
        return own_values
    return {"value": theirs["value"], "method": GROUP_METHOD, "confidence": theirs["confidence"],
            "origin": best["threat_id"]}


def apply_group_classification(conn) -> Dict:
    """Write the group classification on every reference, and give back
    their own values to rows that no longer need it. Idempotent; returns counts."""
    have = {r[1] for r in conn.execute("PRAGMA table_info(threats)")}
    if not {"ai_origin", "asi_origin", "ai_category", "asi_category"} <= have:
        return {"skipped": "columns missing"}
    previous = conn.row_factory
    import sqlite3
    conn.row_factory = sqlite3.Row
    try:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM threats WHERE COALESCE(is_synthetic, 0) = 0 AND (canonical_id IS NOT NULL "
            "OR ai_method = 'group' OR asi_method = 'group')")]
    finally:
        conn.row_factory = previous
    groups: Dict[str, List[Dict]] = {}
    for r in rows:
        if r.get("canonical_id"):
            groups.setdefault(r["canonical_id"], []).append(r)
    owns = {r["id"]: own_classification(r) for r in rows}
    target: Dict[int, Dict] = {}
    for members in groups.values():
        refs = [m for m in members if m.get("duplicate_of") is None]
        if len(members) < 2 or len(refs) != 1:
            continue
        ref = refs[0]
        target[ref["id"]] = {axis: decide(axis, ref, members, owns) for axis in AXES}
    changed, taken = 0, {"ai": 0, "asi": 0}
    for r in rows:
        want = target.get(r["id"])
        if want is None:
            if r.get("ai_method") != GROUP_METHOD and r.get("asi_method") != GROUP_METHOD:
                continue
            want = {axis: {**owns[r["id"]][axis], "origin": None} for axis in AXES}
        sets, values = [], []
        for axis, cols in AXES.items():
            w = want[axis]
            taken[axis] += w["method"] == GROUP_METHOD
            for k in ("value", "method", "confidence", "origin"):
                if r.get(cols[k]) != w[k]:
                    sets.append(f"{cols[k]} = ?")
                    values.append(w[k])
        if sets:
            conn.execute(f"UPDATE threats SET {', '.join(sets)} WHERE id = ?", values + [r["id"]])
            changed += 1
    return {"references": len(target), "from_group": taken, "rows_changed": changed}
