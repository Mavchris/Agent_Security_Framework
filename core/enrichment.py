"""
Enrichment of NEW rows at collection time (Vague D1 part 4, wired into
pipeline/process.py): CWE ids, product and the classification on the
three axes - relevance is already set by the pipeline (core.relevance).

For each new, real (not synthetic) row:
  1. CWE: kept from the scraper (NVD, OSV); otherwise, for a row with one
     CVE id (CVE, EUVD alias...), one NVD call by CVE id - it also gives
     the vulnerable CPEs.
  2. Product, only where empty: package (GHSA/OSV) or repository (GitHub)
     without the network; else the vulnerable CPEs (scraper or the NVD
     call); else the CNA record of the CVE Services API (fallback).
  3. Classification (core.classification_rules), only where empty and
     never on a manual one. A row whose CWE could not be looked up (call
     budget spent, network error) is NOT classified: it stays empty and is
     reported 'pending', for a later run of
     scripts/maintenance/classify_2026_12.py.
  4. Agent category (core.agent_rules.classify_asi, OWASP Agentic 2026),
     only where asi_category is empty and never on a manual one
     (asi_method 'manual'); from the row's weakness class and AI category,
     so not while its CWE is pending. Same rule as
     scripts/maintenance/classify_asi_2026_12.py.

ASIF_OFFLINE=1 (tests): no live call; rows that need one stay pending.
Network: through a cache file (default data/enrichment_cache.json), at most
`max_calls` live calls per run, a pause between calls; every lookup is
logged (cache / live / budget / error). NVD_API_KEY is never logged.
"""

import json
import os
import re
import time
from typing import Dict, Iterable, Optional

from core.agent_rules import ASI_COLUMNS, classify_asi
from core.classification_rules import classify, product_from_cna, product_from_cpes, product_from_row
from core.data_quality import real_cwe_ids

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CNA_URL = "https://cveawg.mitre.org/api/cve/{}"
CVE_SOURCES = ("NVD", "CVE", "EUVD")
CLASS_COLUMNS = ("weakness_class", "weakness_method", "weakness_confidence", "ai_category", "ai_method",
                 "ai_confidence", "classification_reason")


class Lookups:
    """NVD / CVE Services lookups with a cache, a call budget and a log."""

    def __init__(self, get=None, api_key=None, cache_path=None, max_calls=100, pause=0.7, sleep=time.sleep):
        # ASIF_OFFLINE (set by the test suite): no live call at all unless a
        # fake `get` is given; lookups are logged 'offline' and rows stay pending.
        self.offline = get is None and bool(os.environ.get("ASIF_OFFLINE"))
        if get is None:
            import requests
            get = requests.get
        self.get, self.key, self.sleep, self.pause = get, api_key, sleep, pause
        self.max_calls, self.calls = max_calls, 0
        self.cache_path = cache_path
        self.cache = {"nvd": {}, "cna": {}}
        if cache_path and os.path.exists(cache_path):
            with open(cache_path, encoding="utf-8") as f:
                self.cache.update(json.load(f))
        self.log = []

    def _live(self, kind, ident, fn):
        if self.offline:
            self.log.append({"kind": kind, "id": ident, "from": "offline"})
            return {"status": "budget"}
        if self.calls >= self.max_calls:
            self.log.append({"kind": kind, "id": ident, "from": "budget"})
            return {"status": "budget"}
        self.calls += 1
        try:
            res = fn()
        except Exception as e:  # network / HTTP error: this id only
            self.log.append({"kind": kind, "id": ident, "from": "error", "error": type(e).__name__})
            return {"status": "error"}
        finally:
            self.sleep(self.pause)
        self.log.append({"kind": kind, "id": ident, "from": "live", "status": res["status"]})
        return res

    def nvd(self, cve) -> dict:
        if cve in self.cache["nvd"]:
            self.log.append({"kind": "nvd", "id": cve, "from": "cache"})
            return {"status": "ok", **self.cache["nvd"][cve]}

        def call():
            r = self.get(NVD_URL, params={"cveId": cve}, headers={"apiKey": self.key} if self.key else {},
                         timeout=30)
            r.raise_for_status()
            vulns = r.json().get("vulnerabilities") or []
            if not vulns:
                return {"status": "not_found"}
            c = vulns[0].get("cve", {})
            out = {"cwes": real_cwe_ids(d.get("value") for w in c.get("weaknesses", [])
                                        for d in w.get("description", [])),
                   "cpes": [m.get("criteria") for cf in c.get("configurations", []) for n in cf.get("nodes", [])
                            for m in n.get("cpeMatch", []) if m.get("vulnerable") and m.get("criteria")]}
            self.cache["nvd"][cve] = out
            return {"status": "ok", **out}
        return self._live("nvd", cve, call)

    def cna(self, cve) -> dict:
        if cve in self.cache["cna"]:
            self.log.append({"kind": "cna", "id": cve, "from": "cache"})
            return {"status": "ok", "cna": self.cache["cna"][cve]}

        def call():
            r = self.get(CNA_URL.format(cve), timeout=30)
            if getattr(r, "status_code", 200) == 404:
                return {"status": "not_found"}
            r.raise_for_status()
            hit = product_from_cna(r.json())
            self.cache["cna"][cve] = list(hit) if hit else None
            return {"status": "ok", "cna": self.cache["cna"][cve]}
        return self._live("cna", cve, call)

    def save(self):
        if self.cache_path:
            os.makedirs(os.path.dirname(os.path.abspath(self.cache_path)), exist_ok=True)
            with open(self.cache_path, "w", encoding="utf-8") as f:
                json.dump(self.cache, f)


def cve_of(row) -> Optional[str]:
    tid = row.get("threat_id") or ""
    m = re.fullmatch(r"(?:NVD-)?(CVE-\d{4}-\d+)", tid)
    if m:
        return m.group(1)
    try:
        aliases = json.loads(row.get("cve_aliases") or "[]")
    except ValueError:
        aliases = []
    cves = sorted({a for a in aliases if isinstance(a, str) and a.startswith("CVE-")})
    return cves[0] if len(cves) == 1 else None


def enrich_rows(conn, threat_ids: Iterable[str], lookups: Lookups, cpes_by_threat: Optional[Dict] = None) -> dict:
    """Enrich the given rows in place (caller commits). -> report."""
    import sqlite3
    cpes_by_threat = cpes_by_threat or {}
    previous_factory = conn.row_factory
    conn.row_factory = sqlite3.Row
    try:
        return _enrich(conn, threat_ids, lookups, cpes_by_threat)
    finally:
        conn.row_factory = previous_factory


def _enrich(conn, threat_ids, lookups, cpes_by_threat):
    report = {"rows": [], "counts": {}}
    for tid in threat_ids:
        r = conn.execute("SELECT * FROM threats WHERE threat_id = ?", (tid,)).fetchone()
        if r is None:
            continue
        row = dict(r)
        if row.get("is_synthetic"):
            continue
        entry = {"threat_id": tid, "source": row["source"]}
        cve = cve_of(row) if row["source"] in CVE_SOURCES else None
        nvd = None
        pending = False
        # 1. CWE
        if row.get("cwe_ids") is None and cve:
            nvd = lookups.nvd(cve)
            if nvd["status"] == "ok":
                row["cwe_ids"] = json.dumps(nvd["cwes"])
                conn.execute("UPDATE threats SET cwe_ids = ? WHERE id = ? AND cwe_ids IS NULL",
                             (row["cwe_ids"], row["id"]))
                entry["cwe"] = "nvd"
            elif nvd["status"] in ("budget", "error"):
                pending = True
                entry["cwe"] = nvd["status"]
            else:
                entry["cwe"] = nvd["status"]
        # 2. Product
        if row.get("product") is None:
            hit = product_from_row(row)
            if not hit and cve:
                cpes = cpes_by_threat.get(tid)
                if cpes is None and nvd is None:
                    nvd = lookups.nvd(cve)
                if cpes is None and nvd and nvd["status"] == "ok":
                    cpes = nvd["cpes"]
                p = product_from_cpes(cpes or [])
                if p:
                    hit = (p[0], p[1], "cpe")
                else:
                    c = lookups.cna(cve)
                    if c["status"] == "ok" and c.get("cna"):
                        hit = (c["cna"][0], c["cna"][1], "cna")
                    elif c["status"] in ("budget", "error"):
                        entry["product_pending"] = c["status"]
            if hit:
                conn.execute("UPDATE threats SET vendor = ?, product = ?, product_source = ? "
                             "WHERE id = ? AND product IS NULL", (hit[0], hit[1], hit[2], row["id"]))
                entry["product"] = f"{hit[2]}: {hit[0]} / {hit[1]}"
        # 3. Classification
        empty = (row.get("weakness_class") is None and row.get("ai_category") is None
                 and row.get("weakness_method") != "manual" and row.get("ai_method") != "manual")
        if empty and not pending:
            c = classify(row)
            conn.execute(f"UPDATE threats SET {', '.join(k + ' = ?' for k in CLASS_COLUMNS)} WHERE id = ? "
                         "AND weakness_class IS NULL AND ai_category IS NULL "
                         "AND COALESCE(weakness_method, '') != 'manual' AND COALESCE(ai_method, '') != 'manual'",
                         tuple(c[k] for k in CLASS_COLUMNS) + (row["id"],))
            entry["classified"] = f"{c['weakness_class']} / {c['ai_category']}"
            row.update({k: c[k] for k in CLASS_COLUMNS})
        elif pending:
            entry["classified"] = "pending (CWE not looked up)"
        # 4. Agent category (third axis)
        if row.get("asi_category") is None and row.get("asi_method") != "manual" and not pending:
            a = classify_asi(row)
            conn.execute(f"UPDATE threats SET {', '.join(k + ' = ?' for k in ASI_COLUMNS)} WHERE id = ? "
                         "AND asi_category IS NULL AND COALESCE(asi_method, '') != 'manual' "
                         "AND COALESCE(is_synthetic, 0) = 0",
                         tuple(a[k] for k in ASI_COLUMNS) + (row["id"],))
            entry["asi"] = a["asi_category"]
        report["rows"].append(entry)
    report["counts"] = report_counts(report["rows"], lookups)
    report["lookups"] = lookups.log
    return report


def report_counts(rows, lookups: Lookups) -> dict:
    """Counts of an enrichment report's rows."""
    return {
        "rows": len(rows),
        "classified": sum(1 for e in rows if "classified" in e and "pending" not in e["classified"]),
        "pending": sum(1 for e in rows if "pending" in e.get("classified", "")),
        "with_product": sum(1 for e in rows if "product" in e),
        "asi": sum(1 for e in rows if "asi" in e),
        "live_calls": lookups.calls,
    }
