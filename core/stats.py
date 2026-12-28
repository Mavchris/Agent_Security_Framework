"""
Every number shown by the API (/v1), the dashboards and
scripts/audit_counts.py comes from these functions - one source of truth
(Vague D1 part 5). Read only: they take a connection opened with
connect_ro() and never write.

Rules kept here, not in the pages:
- every query goes through a core.views.View (default: real, relevant,
  unique, active source);
- items of different kinds are never added up: vulnerability-only
  figures say so (item_type = 'vulnerability');
- no average severity; severity is always given with its source (cvss,
  cvss_computed, vendor, estimated, not_applicable...);
- out-of-category values (not_applicable, not_agent_specific, unknown,
  other) are returned apart from the categories.
"""

import collections
import json
import re
import sqlite3
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from core.collection_log import freshness, last_runs
from core.data_quality import AI_CATEGORIES, RECORD_FLAGS, WEAKNESS_CLASSES
from core.product_aliases import display_names, ecosystem, products as product_keys
from core.views import View, default_view, exclusion_reasons

VULN = "vulnerability"
AI_SPECIFIC = tuple(f"LLM{i:02d}" for i in range(1, 11)) + ("adversarial_ml",)
AXES = {
    "weakness": {"column": "weakness_class", "confidence": "weakness_confidence", "method": "weakness_method",
                 "out_of_category": ("not_applicable", "unknown", "other")},
    "ai": {"column": "ai_category", "confidence": "ai_confidence", "method": "ai_method",
           "out_of_category": ("unknown",)},
    "asi": {"column": "asi_category", "confidence": "asi_confidence", "method": "asi_method",
            "out_of_category": ("not_applicable", "not_agent_specific", "unknown")},
}
CONFIDENCES = ("high", "medium", "low")
# Columns a breakdown may group by (never user-chosen SQL).
GROUPABLE = {"source", "item_type", "severity", "severity_source", "product_source", "weakness_class",
             "ai_category", "asi_category", "published_precision",
             "threat_type"}  # threat_type: legacy field (old keyword classification), kept for compatibility only
LIST_COLUMNS = ("threat_id", "title", "source", "item_type", "published_at", "published_precision", "severity",
                "severity_source", "cvss_score", "weakness_class", "weakness_confidence", "ai_category",
                "ai_confidence", "asi_category", "asi_confidence", "product", "vendor", "product_source",
                "kev_date_added", "kev_ransomware_use", "record_flags", "url")


def connect_ro(db_path) -> sqlite3.Connection:
    """Read-only connection (SQLite refuses any write on it)."""
    conn = sqlite3.connect(f"{Path(db_path).resolve().as_uri()}?mode=ro", uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _scalar(conn, sql, params=()):
    return conn.execute(sql, params).fetchone()[0]


def _where(view: View, extra: Iterable[str] = ()) -> str:
    return " AND ".join([f"({view.where})", *[f"({e})" for e in extra]])


def total(conn, view: View = None, item_type: Optional[str] = None) -> int:
    view = view or default_view()
    extra, params = (["item_type = ?"], [item_type]) if item_type else ([], [])
    return _scalar(conn, f"SELECT COUNT(*) FROM threats WHERE {_where(view, extra)}", params)


def breakdown(conn, column, view: View = None, item_type: Optional[str] = None,
              extra: Iterable[str] = (), params: Iterable = ()) -> List[dict]:
    """[{value, count}] by one column, largest first (NULL kept, as None)."""
    if column not in GROUPABLE:
        raise ValueError(f"cannot group by {column!r}")
    view = view or default_view()
    cond, args = list(extra), list(params)
    if item_type:
        cond.append("item_type = ?")
        args.append(item_type)
    rows = conn.execute(f"SELECT {column} AS value, COUNT(*) AS count FROM threats WHERE {_where(view, cond)} "
                        f"GROUP BY {column} ORDER BY count DESC, value", args).fetchall()
    return [{"value": r["value"], "count": r["count"]} for r in rows]


# --- overview ------------------------------------------------------------------

def overview(conn, view: View = None, now=None) -> dict:
    """now: clock of the freshness alert (tests)."""
    view = view or default_view()
    vuln = ["item_type = 'vulnerability'"]
    n_vuln = total(conn, view, VULN)
    ai_marks = ",".join("?" * len(AI_SPECIFIC))
    w_vuln = _where(view, vuln)
    classic = _scalar(conn, f"SELECT COUNT(*) FROM threats WHERE {w_vuln} AND ai_category = 'not_ai_specific'")
    ai_specific = _scalar(conn, f"SELECT COUNT(*) FROM threats WHERE {w_vuln} AND ai_category IN ({ai_marks})",
                          AI_SPECIFIC)
    # Month of publication only when the date is known to the month at least.
    months = conn.execute(f"SELECT substr(published_at, 1, 7) AS month, COUNT(*) AS count FROM threats "
                          f"WHERE {w_vuln} AND published_precision IN ('day', 'month') AND published_at IS NOT NULL "
                          f"GROUP BY month ORDER BY month").fetchall()
    in_months = sum(r["count"] for r in months)
    return {
        "view": view.describe(),
        "tiles": {
            "total": total(conn, view),
            "vulnerabilities": n_vuln,
            "vulnerabilities_classic": classic,
            "vulnerabilities_ai_specific": ai_specific,
            "vulnerabilities_ai_unclassified": n_vuln - classic - ai_specific,
            "vulnerabilities_kev": _scalar(conn, f"SELECT COUNT(*) FROM threats WHERE {w_vuln} "
                                                 f"AND kev_date_added IS NOT NULL"),
            "distinct_products": len(_product_table(conn, w_vuln, [])),
            "last_collection": last_runs(conn),
            "collection_freshness": freshness(conn, now),
        },
        "agents": agents(conn, view),
        "by_source": breakdown(conn, "source", view),
        "by_item_type": breakdown(conn, "item_type", view),
        "by_publication_month": {"items": [{"month": r["month"], "count": r["count"]} for r in months],
                                 "vulnerabilities_without_month": n_vuln - in_months},
    }


def agents(conn, view: View = None) -> dict:
    """Threats linked to an AI agent (core.agent_rules: an agent product or a
    strong agent signal - asi_category other than not_applicable), split by the
    agent axis: an agent-specific risk (ASI01-ASI10), a classic flaw in an
    agent component (not_agent_specific), undetermined (unknown). The counts are
    vulnerabilities only, like the agent axis of axes(item_type='vulnerability')
    (item types are never added up); by_item_type lists every item type linked
    to an agent, each apart."""
    view = view or default_view()
    linked = ["asi_category IS NOT NULL", "asi_category != 'not_applicable'"]
    vuln = [f"item_type = '{VULN}'"]
    count = lambda extra: _scalar(conn, f"SELECT COUNT(*) FROM threats WHERE {_where(view, linked + vuln + extra)}")
    out = {"linked": count([]),
           "agent_specific": count(["asi_category LIKE 'ASI%'"]),
           "classic": count(["asi_category = 'not_agent_specific'"]),
           "undetermined": count(["asi_category = 'unknown'"])}
    out["by_item_type"] = {r[0]: r[1] for r in conn.execute(
        f"SELECT item_type, COUNT(*) FROM threats WHERE {_where(view, linked)} GROUP BY 1 ORDER BY 2 DESC, 1")}
    return out


# --- the three axes ------------------------------------------------------------

def _confidence_filter(confidence: Optional[Dict[str, Iterable[str]]]):
    """{"weakness": ["high"], ...} -> SQL conditions and params."""
    cond, args = [], []
    for axis, levels in (confidence or {}).items():
        levels = [lv for lv in levels or () if lv in CONFIDENCES]
        if axis in AXES and levels:
            cond.append(f"{AXES[axis]['confidence']} IN ({','.join('?' * len(levels))})")
            args += levels
    return cond, args


def axes(conn, view: View = None, item_type: Optional[str] = None,
         confidence: Optional[Dict[str, Iterable[str]]] = None) -> dict:
    view = view or default_view()
    cond, args = _confidence_filter(confidence)
    if item_type:
        cond.append("item_type = ?")
        args.append(item_type)
    out = {"view": view.describe(), "item_type": item_type, "confidence_filter": confidence or {}}
    n = _scalar(conn, f"SELECT COUNT(*) FROM threats WHERE {_where(view, cond)}", args)
    for axis, spec in AXES.items():
        col, conf = spec["column"], spec["confidence"]
        rows = conn.execute(f"SELECT {col} AS value, COUNT(*) AS count FROM threats WHERE {_where(view, cond)} "
                            f"GROUP BY {col} ORDER BY count DESC, value", args).fetchall()
        by_conf = dict(conn.execute(f"SELECT {conf}, COUNT(*) FROM threats WHERE {_where(view, cond)} "
                                    f"GROUP BY {conf}", args).fetchall())
        per_value = collections.defaultdict(dict)
        for v, c, k in conn.execute(f"SELECT {col}, {conf}, COUNT(*) FROM threats WHERE {_where(view, cond)} "
                                    f"GROUP BY 1, 2", args):
            per_value[v][c] = k
        # each value with its own confidence split: the low-confidence share is visible per bar
        items = [{"value": r["value"], "count": r["count"],
                  "by_confidence": {c: per_value[r["value"]].get(c, 0) for c in CONFIDENCES}} for r in rows]
        low = by_conf.get("low", 0)
        out[axis] = {
            "total": n,
            "categories": [i for i in items if i["value"] not in spec["out_of_category"] and i["value"] is not None],
            "out_of_category": [i for i in items if i["value"] in spec["out_of_category"] or i["value"] is None],
            "by_confidence": {c: by_conf.get(c, 0) for c in CONFIDENCES},
            "low_confidence_share": round(low / n, 4) if n else 0.0,
        }
    return out


def crosstab(conn, view: View = None, item_type: Optional[str] = VULN) -> dict:
    """weakness_class x ai_category counts ({weakness: {ai: count}})."""
    view = view or default_view()
    extra, args = (["item_type = ?"], [item_type]) if item_type else ([], [])
    cells = {}
    for w, a, c in conn.execute(f"SELECT weakness_class, ai_category, COUNT(*) FROM threats "
                                f"WHERE {_where(view, extra)} GROUP BY 1, 2", args):
        cells.setdefault(w, {})[a] = c
    return {"view": view.describe(), "item_type": item_type, "cells": cells,
            "total": sum(c for row in cells.values() for c in row.values())}


# --- products, severity --------------------------------------------------------

def _product_table(conn, where: str, args: list) -> dict:
    """product key -> {count, sources, raw: Counter((raw name, vendor) -> n)}.
    The key is core.product_aliases' (lower-cased name, joined by the proven
    groups, split by vendor for a generic name)."""
    keys = product_keys()
    table = {}
    for r in conn.execute(f"SELECT product, vendor, product_source, COUNT(*) AS n FROM threats "
                          f"WHERE {where} AND product IS NOT NULL GROUP BY product, vendor, product_source", args):
        k = keys.key(r["product"], r["vendor"])
        e = table.setdefault(k, {"count": 0, "sources": set(), "raw": collections.Counter()})
        e["count"] += r["n"]
        e["sources"].add(r["product_source"])
        e["raw"][(r["product"], r["vendor"])] += r["n"]
    return table


def product_exclusion(exclude: Iterable[str]):
    """(sql condition, args, keys) leaving out the rows of these product keys."""
    keys = sorted({p.strip().lower() for p in exclude if p and p.strip()})
    if not keys:
        return None, [], []
    parts, args = [], []
    for k in keys:
        c, a = product_keys().key_condition(k)
        parts.append(c)
        args += a
    return f"(product IS NULL OR NOT ({' OR '.join(parts)}))", args, keys


def _product_entry(k: str, e: dict, display: Optional[str] = None) -> dict:
    return {"product": k, "display": display or k, "count": e["count"], "product_sources": sorted(x for x in e["sources"] if x),
            "raw_names": [{"product": p, "vendor": v, "ecosystem": ecosystem(p), "count": c}
                          for (p, v), c in sorted(e["raw"].items(), key=lambda x: (-x[1], x[0][0], str(x[0][1])))]}


def products(conn, view: View = None, exclude: Iterable[str] = (), top: int = 20,
             focus: Optional[str] = None) -> dict:
    """Products of the vulnerabilities, by product key (core.product_aliases:
    lower-cased name, proven groups joined, generic names split by vendor).
    exclude: product keys left out of every figure here (e.g. one dominant
    product). Each top product lists the raw names it covers, with their
    ecosystem and vendor. focus: one product key whose entry is returned
    as well ("focus", None when it has no vulnerability here), wherever it
    ranks."""
    view = view or default_view()
    cond = ["item_type = 'vulnerability'"]
    ex_cond, excl_args, excl = product_exclusion(exclude)
    if ex_cond:
        cond.append(ex_cond)
    w = _where(view, cond)
    n = _scalar(conn, f"SELECT COUNT(*) FROM threats WHERE {w}", excl_args)
    table = _product_table(conn, w, excl_args)
    with_product = sum(e["count"] for e in table.values())
    ranked = sorted(table.items(), key=lambda kv: (-kv[1]["count"], kv[0]))[:int(top)]
    names = display_names(table)
    first = ranked[0][1]["count"] if ranked else 0
    return {"view": view.describe(), "excluded_products": excl, "vulnerabilities": n,
            "with_product": with_product, "without_product": n - with_product,
            "distinct_products": len(table),
            "top_share": round(first / with_product, 4) if with_product else 0.0,
            "top": [_product_entry(k, e, names[k]) for k, e in ranked],
            "focus": (_product_entry(focus.strip().lower(), table[focus.strip().lower()], names[focus.strip().lower()])
                      if focus and focus.strip().lower() in table else None),
            "by_product_source": breakdown(conn, "product_source", view, VULN, cond[1:], excl_args)}


# Every severity source, in the order the pages show them (one column each, never averaged).
SEVERITY_SOURCES = ("cvss", "cvss_computed", "vendor", "estimated", "not_applicable", "unknown")
SEVERITIES = ("critical", "high", "medium", "low", "none", "unknown", "not_applicable")
KEV_COLUMNS = ("threat_id", "title", "source", "product", "vendor", "severity", "severity_source", "cvss_score",
               "kev_date_added", "kev_ransomware_use", "published_at", "published_precision")


def severity(conn, view: View = None) -> dict:
    """Vulnerabilities by severity, per severity source - no average. Each
    source of SEVERITY_SOURCES is listed, with 0 when no vulnerability has it.
    Other item types are given apart (their severity is not that of a
    vulnerability), never added to the vulnerabilities. KEV: count, known
    ransomware use, and the KEV vulnerabilities themselves, latest addition
    first."""
    view = view or default_view()
    w = _where(view, ["item_type = 'vulnerability'"])
    table = {}
    for src, sev, c in conn.execute(f"SELECT severity_source, severity, COUNT(*) FROM threats WHERE {w} "
                                    f"GROUP BY 1, 2"):
        table.setdefault(src, {})[sev] = c
    known = list(SEVERITY_SOURCES) + sorted(k for k in table if k not in SEVERITY_SOURCES and k is not None)
    if None in table:
        known.append(None)
    sources = [{"source": src, "total": sum(table.get(src, {}).values()),
                "by_severity": {sev: table.get(src, {}).get(sev, 0)
                                for sev in list(SEVERITIES) + sorted(k for k in table.get(src, {})
                                                                     if k not in SEVERITIES and k is not None)}}
               for src in known]
    other, w_other = {}, _where(view, ["item_type != 'vulnerability'"])
    for it, src, c in conn.execute(f"SELECT item_type, severity_source, COUNT(*) FROM threats "
                                   f"WHERE {w_other} GROUP BY 1, 2 ORDER BY 1, 2"):
        other.setdefault(it, {})[src] = c
    kev_rows = conn.execute(f"SELECT {', '.join(KEV_COLUMNS)} FROM threats WHERE {w} AND kev_date_added IS NOT NULL "
                            f"ORDER BY kev_date_added DESC, threat_id").fetchall()
    return {"view": view.describe(), "vulnerabilities": total(conn, view, VULN), "by_source_and_severity": table,
            "sources": sources, "other_item_types": other,
            "kev": {"count": len(kev_rows),
                    "ransomware_known": sum(1 for r in kev_rows if r["kev_ransomware_use"] == "Known"),
                    "items": [dict(r) for r in kev_rows]}}


# --- catalogue -----------------------------------------------------------------

FILTERS = ("source", "item_type", "weakness_class", "ai_category", "asi_category", "severity", "severity_source",
           "product", "flag", "kev", "q", "published_from", "published_to", "weakness_confidence",
           "ai_confidence", "asi_confidence")


def _list_conditions(filters: dict):
    cond, args = [], []
    f = {k: v for k, v in (filters or {}).items() if v not in (None, "", [])}
    for col in ("source", "item_type", "weakness_class", "ai_category", "asi_category", "severity",
                "severity_source", "weakness_confidence", "ai_confidence", "asi_confidence"):
        if col in f:
            vals = f[col] if isinstance(f[col], (list, tuple)) else [f[col]]
            cond.append(f"{col} IN ({','.join('?' * len(vals))})")
            args += list(vals)
    if "product" in f:
        c, a = product_keys().key_condition(f["product"])
        cond.append(c)
        args += a
    if "flag" in f:
        if f["flag"] not in RECORD_FLAGS:
            raise ValueError(f"unknown record flag {f['flag']!r}")
        cond.append("record_flags LIKE ?")
        args.append(f'%"{f["flag"]}"%')
    if "kev" in f:
        cond.append("kev_date_added IS NOT NULL" if str(f["kev"]).lower() in ("1", "true", "yes")
                    else "kev_date_added IS NULL")
    for key, op in (("published_from", ">="), ("published_to", "<=")):
        if key in f:
            # published_at is a date (YYYY-MM-DD; a month or a year counts from its first day):
            # both bounds are included
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(f[key])):
                raise ValueError(f"{key} must be a date YYYY-MM-DD")
            cond.append(f"published_at {op} ?")
            args.append(str(f[key]))
    if "q" in f:
        term = "%" + str(f["q"]).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        # identifier, title, description and product (the catalogue searches "an identifier, a product...")
        cond.append("(threat_id LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' "
                    "OR product LIKE ? ESCAPE '\\')")
        args += [term] * 4
    return cond, args


PAGE_SIZE_MAX = 200


def list_threats(conn, view: View = None, filters: Optional[dict] = None, page: int = 1, page_size: int = 50) -> dict:
    """One page of the filtered list. Order is stable (publication date, then
    threat_id, which is unique), so pages never overlap or skip a row while
    the data does not change. "truncated" says the page does not hold every
    matching row: the catalogue must not present it as the full result."""
    view = view or default_view()
    page, page_size = max(1, int(page)), max(1, min(int(page_size), PAGE_SIZE_MAX))
    cond, args = _list_conditions(filters)
    w = _where(view, cond)
    n = _scalar(conn, f"SELECT COUNT(*) FROM threats WHERE {w}", args)
    offset = (page - 1) * page_size
    rows = conn.execute(f"SELECT {', '.join(LIST_COLUMNS)}, description FROM threats WHERE {w} "
                        f"ORDER BY COALESCE(published_at, '') DESC, threat_id LIMIT ? OFFSET ?",
                        args + [page_size, offset]).fetchall()
    pages = -(-n // page_size)
    return {"view": view.describe(), "filters": {k: v for k, v in (filters or {}).items() if v not in (None, "", [])},
            "total": n, "page": page, "page_size": page_size, "pages": pages, "returned": len(rows),
            "has_previous": page > 1 and n > 0, "has_next": offset + len(rows) < n,
            "truncated": len(rows) < n, "items": [_list_item(dict(r)) for r in rows]}


SUMMARY_CHARS = 160
_ID_PREFIX = re.compile(r"^(?:CVE|GHSA|EUVD|PYSEC|GO|MAL|OSV|CNVD|BDU|JVN|ATLAS|AML)[\w.-]*:\s*", re.I)


def text_summary(text: Optional[str], limit: int = SUMMARY_CHARS) -> Optional[str]:
    """The start of a text for a list: Markdown headings and marks removed,
    spaces collapsed, an identifier prefix removed, cut at the last whole word before `limit` characters with "…"
    (source titles, NVD's especially, are cut mid-word)."""
    # Markdown of GitHub advisories: heading lines ("### Summary") dropped, emphasis and code marks removed
    lines = [ln for ln in (text or "").splitlines() if not re.match(r"\s*#{1,6}\s", ln)]
    t = re.sub(r"(\*\*|__|`)", "", " ".join(" ".join(lines).split()))
    t = _ID_PREFIX.sub("", t)
    if not t:
        return None
    if len(t) <= limit:
        return t
    cut = t[:limit + 1]
    cut = cut[:cut.rfind(" ")] if " " in cut[1:] else t[:limit]
    return cut.rstrip(" ,;:.-–—(\"'") + "…"


def _list_item(row: dict) -> dict:
    """A list row: the description gives way to its summary (the full text is in the card)."""
    desc = row.pop("description", None)
    row["summary"] = text_summary(desc) or text_summary(row.get("title"))
    return _clean(row)


def _clean(row: dict) -> dict:
    if isinstance(row.get("record_flags"), str):
        try:
            row["record_flags"] = json.loads(row["record_flags"])
        except ValueError:
            pass
    for k in ("cve_aliases", "cwe_ids"):
        if isinstance(row.get(k), str):
            try:
                row[k] = json.loads(row[k])
            except ValueError:
                pass
    return row


def get_threat(conn, threat_id: str) -> Optional[dict]:
    """One record by id, readable even when the default view excludes it
    (excluded_by says why); with its linked duplicates."""
    r = conn.execute("SELECT * FROM threats WHERE threat_id = ?", (threat_id,)).fetchone()
    if r is None:
        return None
    row = _clean(dict(r))
    row["excluded_by"] = exclusion_reasons(row)
    ref = row.get("duplicate_of")
    row["duplicate_of_threat_id"] = (_scalar(conn, "SELECT threat_id FROM threats WHERE id = ?", (ref,))
                                     if ref is not None else None)
    row["duplicates"] = [x[0] for x in conn.execute("SELECT threat_id FROM threats WHERE duplicate_of = ? "
                                                     "ORDER BY threat_id", (row["id"],))]
    row.pop("test_payload", None)
    row.pop("detection_keywords", None)
    # French versions of the config/ notes its reasons quote (core.config_notes)
    from core.config_notes import notes_fr
    row["notes_fr"] = notes_fr(row)
    # the product as counted in the figures (core.product_aliases) and its ecosystem
    row["product_key"] = product_keys().key(row.get("product"), row.get("vendor"))
    row["product_ecosystem"] = ecosystem(row.get("product"))
    return row


# The three axes as the rules write them: (value, method, confidence). The reason text is not
# compared: it is an explanation, not the classification.
DRIFT_AXES = {
    "weakness": ("weakness_class", "weakness_method", "weakness_confidence"),
    "ai": ("ai_category", "ai_method", "ai_confidence"),
    "asi": ("asi_category", "asi_method", "asi_confidence"),
}


def rule_drift(conn, view: View = None) -> dict:
    """
    Rows whose stored classification differs from what the current rules give, per axis.
    Scope: every non-synthetic row classified by the rules (the rows the maintenance scripts
    may refresh); rows classified by hand (method 'manual'), rows showing a value taken from a
    duplicate (method 'group', core.group_classification - compared on their own values instead
    would always differ) and rows not classified yet on an axis are counted apart, never as a
    difference. `in_view` repeats the counts for the rows
    of the view. Read only: nothing is rewritten here (that is `--refresh`, with a backup).
    """
    from core.agent_rules import classify_asi
    from core.classification_rules import classify

    view = view or default_view()
    in_view = {r[0] for r in conn.execute(f"SELECT id FROM threats WHERE {view.where}")}
    rows = conn.execute("SELECT * FROM threats WHERE COALESCE(is_synthetic, 0) = 0 ORDER BY id").fetchall()
    zero = {"checked": 0, "differs": 0, "value_differs": 0}
    out = {axis: {**zero, "manual": 0, "group": 0, "unclassified": 0, "in_view": dict(zero), "examples": []}
           for axis in DRIFT_AXES}
    for r in rows:
        row = dict(r)
        own = classify(row)
        # the agent rule reads the AI category: the row's own one, not a value taken from its group
        asi_input = {**row, **{k: own[k] for k in ("ai_category", "ai_method", "ai_confidence")}} \
            if row.get("ai_method") == "group" else row
        now = {**own, **classify_asi(asi_input)}
        for axis, cols in DRIFT_AXES.items():
            a = out[axis]
            if row.get(cols[0]) is None:
                a["unclassified"] += 1
                continue
            if row.get(cols[1]) == "manual":
                a["manual"] += 1
                continue
            if row.get(cols[1]) == "group":
                a["group"] += 1
                continue
            scopes = [a, a["in_view"]] if row["id"] in in_view else [a]
            differs = any(row.get(c) != now[c] for c in cols)
            for sc in scopes:
                sc["checked"] += 1
                sc["differs"] += differs
                sc["value_differs"] += row.get(cols[0]) != now[cols[0]]
            if differs and len(a["examples"]) < 20:
                a["examples"].append({"threat_id": row["threat_id"],
                                      "stored": [row.get(c) for c in cols], "rules": [now[c] for c in cols]})
    return {"view": view.describe(), "scope": "non-synthetic rows classified by the rules", **out}


_DRIFT_CACHE: Dict[tuple, dict] = {}


def rule_drift_cached(conn, db_path, view: View = None) -> dict:
    """rule_drift(), computed once per state of the database file (path, mtime of the file and of its
    WAL) and view: every rule is re-run on every row (several seconds), so a page reads the cached
    result; any write to the database changes the key. `computed_at` says when it was computed."""
    import os
    from datetime import datetime, timezone
    view = view or default_view()
    path = os.path.abspath(str(db_path))
    stamp = tuple(os.path.getmtime(p) if os.path.exists(p) else None for p in (path, path + "-wal"))
    key = (path, stamp, json.dumps(view.describe(), sort_keys=True))
    if key not in _DRIFT_CACHE:
        _DRIFT_CACHE.clear()
        _DRIFT_CACHE[key] = {**rule_drift(conn, view),
                             "computed_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    return _DRIFT_CACHE[key]


def source_rows(conn, view: View = None) -> dict:
    """Per `source` value: rows in the database, synthetic ones, rows in the view, last row collected."""
    view = view or default_view()
    out = {}
    for src, n, syn, last in conn.execute("SELECT source, COUNT(*), SUM(COALESCE(is_synthetic, 0)), "
                                          "MAX(collected_at) FROM threats GROUP BY source"):
        out[src] = {"rows": n, "synthetic": syn or 0, "in_view": 0, "last_row_collected": last}
    for src, n in conn.execute(f"SELECT source, COUNT(*) FROM threats WHERE {view.where} GROUP BY source"):
        out[src]["in_view"] = n
    return out


def collections_by_source(conn) -> dict:
    """Pipeline source name -> the last run of the journal that collected it
    ({finished_at, status, count, failed}); a source no run names is absent."""
    has = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'collection_runs'").fetchone()
    if not has:
        return {}
    out = {}
    for fin, status, counts, failed in conn.execute(
            "SELECT finished_at, status, source_counts, failed_sources FROM collection_runs "
            "WHERE finished_at IS NOT NULL ORDER BY finished_at, id"):
        failed = json.loads(failed) if failed else []
        for name, n in (json.loads(counts) if counts else {}).items():
            out[name] = {"finished_at": fin, "status": status, "count": n, "failed": name in failed}
        for name in failed:
            out.setdefault(name, {"finished_at": fin, "status": status, "count": 0, "failed": True})["failed"] = True
    return out


def version_ranges(conn, view: View = None) -> dict:
    """Vulnerabilities of the view with no known version range (none for them nor for their duplicate
    group): the component analysis cannot tie them to an installed version. pending: waiting for a new
    lookup at the next collection (core.range_sources)."""
    view = view or default_view()
    vulns = f"{view.where} AND item_type = 'vulnerability'"
    total = _scalar(conn, f"SELECT COUNT(*) FROM threats WHERE {vulns}")
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if "affected_ranges" not in tables:
        return {"vulnerabilities": total, "without_range": total, "pending": 0}
    grouped = ("COALESCE(canonical_id, threat_id) NOT IN (SELECT DISTINCT COALESCE(t2.canonical_id, t2.threat_id) "
               "FROM affected_ranges r JOIN threats t2 ON t2.threat_id = r.threat_id)")
    without = _scalar(conn, f"SELECT COUNT(*) FROM threats WHERE {vulns} AND {grouped}")
    pending = (_scalar(conn, f"SELECT COUNT(*) FROM threats WHERE {vulns} AND {grouped} AND threat_id IN "
                             "(SELECT threat_id FROM range_checks WHERE status = 'pending')")
               if "range_checks" in tables else 0)
    return {"vulnerabilities": total, "without_range": without, "pending": pending}


def method(conn, db_path, view: View = None) -> dict:
    """Page Méthode et sources: the sources (core.method) with their figures, the published measure,
    the changes made after it, the rule-drift counter (cached), the known limits."""
    from core import method as M
    view = view or default_view()
    rows, runs = source_rows(conn, view), collections_by_source(conn)
    kev = {"marked": _scalar(conn, "SELECT COUNT(*) FROM threats WHERE kev_date_added IS NOT NULL"),
           "marked_in_view": _scalar(conn, f"SELECT COUNT(*) FROM threats WHERE {view.where} "
                                           f"AND kev_date_added IS NOT NULL")}
    sources = []
    for src in M.SOURCES:
        mine = [rows[s] for s in src["db_sources"] if s in rows]
        last_rows = [r["last_row_collected"] for r in mine if r["last_row_collected"]]
        sources.append({**src,
                        "rows": sum(r["rows"] for r in mine), "synthetic": sum(r["synthetic"] for r in mine),
                        "in_view": sum(r["in_view"] for r in mine),
                        "by_db_source": {s: rows[s] for s in src["db_sources"] if s in rows},
                        "last_collection": runs.get(src["pipeline"]) if src["pipeline"] else None,
                        "last_row_collected": max(last_rows) if last_rows else None,
                        **({"kev": kev} if src["id"] == "kev" else {})})
    listed = {s for src in M.SOURCES for s in src["db_sources"]}
    lo, hi = M.wilson(M.MEASURE["test"]["right"], M.MEASURE["test"]["rows"])
    return {"view": view.describe(), "statuses": list(M.STATUSES), "sources": sources,
            "unlisted_sources": sorted(set(rows) - listed),
            "measure": {**M.MEASURE, "interval_95": [lo, hi], "limits": M.MEASURE_LIMITS},
            "changes": M.CHANGES, "limits": M.LIMITS,
            "rule_drift": rule_drift_cached(conn, db_path, view),
            "last_collection": last_runs(conn),
            "version_ranges": version_ranges(conn, view)}


def audit(conn, view: View = None) -> dict:
    """Everything the pages show, in one dict - what scripts/audit_counts.py prints."""
    view = view or default_view()
    return {"overview": overview(conn, view), "axes": axes(conn, view), "crosstab": crosstab(conn, view),
            "products": products(conn, view), "severity": severity(conn, view),
            "rule_drift": rule_drift(conn, view)}


assert set(WEAKNESS_CLASSES) >= set(AXES["weakness"]["out_of_category"])
assert set(AI_CATEGORIES) >= set(AXES["ai"]["out_of_category"])
