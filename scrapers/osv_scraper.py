"""
GHSA / OSV advisories for a versioned list of AI packages (Vague D1bis).

Source: the OSV API (https://api.osv.dev/v1/query, one query per package,
paginated), which serves GitHub Security Advisories (GHSA-*) and other
databases (PYSEC-* PyPA, GO-* Go, MAL-* OpenSSF malicious packages...).
Package list: config/osv_ai_packages.json (validated by the maintainer).
Window: advisories published since the list's "since" date (2023-01-01,
as NVD).

Licences (per database, see DATA_SOURCES): GHSA CC-BY-4.0 - attribution
required, shown in DATA_SOURCES and the web front's footer.

One row per advisory:
  - an advisory found for several listed packages is stored once, with
    every listed package it affects;
  - a non-GHSA record (PYSEC, GO...) whose aliases include a GHSA advisory
    returned for a listed package (even outside the window - same
    vulnerability) is not stored again (counted in stats);
  - withdrawn advisories are skipped (counted).

Real publication date (maintainer decision 2026-12-11): PYSEC and GO
records are often REPUBLISHED years later (e.g. PYSEC-2026-441 for
CVE-2022-46741). When they carry a CVE or GHSA alias, their own
"published" is never used: the date is the NVD
publication date of their CVE alias when the database has it, otherwise
unknown (published_at NULL, published_precision "unknown"). The window
(since 2023-01-01) applies to that real date; with no real date, a CVE id
from 2023 or later proves publication in the window (a CVE is published in
its reservation year or later), anything else is left out and counted.
GHSA and MAL records, and PYSEC/GO records with no CVE/GHSA alias at all
(the original publication, e.g. GO-2026-6911), keep their own date.

MAL-* (OpenSSF malicious packages: a malicious release of a listed
package) are stored as item_type "incident", severity not_applicable.

The first `trial` packages (default 3) are queried first and written to
the collection log (logs/osv_collection_<ts>.json) before the others; an
error there stops the collection.
The advisory must really affect the listed package: its "affected" list
is checked, not just the query that returned it.

Severity: OSV publishes the CVSS VECTOR, not the score. The vector is
stored (cvss_vector), the base score is computed with the `cvss` library
(Red Hat, LGPL-3.0+), severity_source "cvss_computed"; CVSS v4 is preferred
when both are given. The database's own label (GHSA LOW / MODERATE / HIGH /
CRITICAL) is stored in severity_label; with no vector, the severity comes
from that label (severity_source "vendor").
"""

import json
import os
import time

import requests

from core.data_quality import MAX_DESCRIPTION_CHARS, normalize_severity, real_cwe_ids, severity_from_cvss
from scrapers.base_scraper import BaseScraper
from core.paths import LOG_DIR
from core.range_sources import trim_osv

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
DEFAULT_PACKAGES_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "osv_ai_packages.json")
_VECTOR_PREFERENCE = ("CVSS_V4", "CVSS_V3")


def load_package_list(path=DEFAULT_PACKAGES_FILE):
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    return cfg["packages"], cfg.get("since", "2023-01-01")


def package_key(ecosystem, name):
    return f"{ecosystem}/{name}"


def compute_cvss(vector):
    """(base score, severity) from a CVSS v3.x / v4.0 vector, or (None, None)."""
    try:
        from cvss import CVSS3, CVSS4
        if vector.startswith("CVSS:4.0/"):
            c = CVSS4(vector)
            return float(c.base_score), severity_from_cvss(c.base_score)
        if vector.startswith("CVSS:3."):
            score = float(CVSS3(vector).scores()[0])
            return score, severity_from_cvss(score)
    except Exception:
        pass
    return None, None


def pick_vector(record):
    """Preferred CVSS vector of an OSV record (top level, else per affected package)."""
    entries = list(record.get("severity") or [])
    for a in record.get("affected") or []:
        entries += a.get("severity") or []
    for kind in _VECTOR_PREFERENCE:
        for e in entries:
            if e.get("type") == kind and e.get("score"):
                return e["score"]
    return None


class OSVScraper(BaseScraper):
    SOURCE_NAME = "GHSA / OSV"
    ITEM_LABEL = "OSV advisories for AI packages"
    DEFAULT_OUTPUT_FILE = "data/raw_osv.json"

    def __init__(self, packages=None, since=None, pause=0.2, post=requests.post, nvd_dates=None,
                 log_dir=LOG_DIR):
        super().__init__(base_url=OSV_QUERY_URL)
        listed, default_since = load_package_list() if packages is None else (packages, "2023-01-01")
        self.packages = listed
        self.since = since or default_since
        self.pause = pause
        self.post = post
        self.nvd_dates = nvd_dates or {}
        self.log_dir = log_dir
        self.stats = {}
        self.log_path = None

    def query_package(self, name, ecosystem):
        records, token = [], None
        while True:
            body = {"package": {"name": name, "ecosystem": ecosystem}}
            if token:
                body["page_token"] = token
            r = self.post(OSV_QUERY_URL, json=body, timeout=30)
            r.raise_for_status()
            data = r.json()
            records += data.get("vulns", [])
            token = data.get("next_page_token")
            if not token:
                return records
            time.sleep(self.pause)

    def real_date(self, rec):
        """(date or None, how) - see the module docstring."""
        oid = rec["id"]
        if oid.startswith(("GHSA-", "MAL-")):
            return (rec.get("published") or "")[:10] or None, "own"
        if not any(a.upper().startswith(("CVE-", "GHSA-")) for a in rec.get("aliases") or []):
            # No CVE/GHSA alias: this record IS the original publication.
            return (rec.get("published") or "")[:10] or None, "own_no_alias"
        cves = sorted(a for a in rec.get("aliases") or [] if a.upper().startswith("CVE-"))
        dates = [self.nvd_dates[c] for c in cves if self.nvd_dates.get(c)]
        if dates:
            return min(dates), "nvd_alias"
        return None, "unknown"

    def _in_window(self, rec, date):
        if date:
            return date >= self.since
        cve_years = [int(a[4:8]) for a in rec.get("aliases") or []
                     if a.upper().startswith("CVE-") and a[4:8].isdigit()]
        return bool(cve_years) and min(cve_years) >= int(self.since[:4])

    def fetch(self, limit=None, trial=3):
        """limit: at most N advisories per package (test collections).
        trial: packages queried first and logged; an error there aborts."""
        listed = {package_key(p["ecosystem"], p["name"]) for p in self.packages}
        by_id, per_package, seen_ghsa, alias_ids = {}, {}, set(), set()
        skipped = {"before_window": 0, "withdrawn": 0, "not_affecting_listed_package": 0,
                   "unknown_date_cve_before_window_or_no_cve": 0}
        date_how = {"own": 0, "own_no_alias": 0, "nvd_alias": 0, "unknown": 0}
        trial_log = []
        for i, p in enumerate(self.packages):
            key = package_key(p["ecosystem"], p["name"])
            try:
                records = self.query_package(p["name"], p["ecosystem"])
            except requests.RequestException as e:
                self._record_error(f"{key}: {type(e).__name__}")
                if i < trial:
                    trial_log.append({"package": key, "status": "error", "error": type(e).__name__})
                    self._write_log({"status": "aborted_after_trial", "trial": trial_log})
                    raise RuntimeError(f"OSV trial failed on {key}: {type(e).__name__}") from e
                continue
            seen_ghsa.update(r["id"] for r in records if r["id"].startswith("GHSA-"))
            kept = 0
            for rec in sorted(records, key=lambda r: r.get("published") or "", reverse=True):
                if limit and kept >= limit:
                    break
                if rec.get("withdrawn"):
                    skipped["withdrawn"] += 1
                    continue
                affected = {package_key((a.get("package") or {}).get("ecosystem"),
                                        (a.get("package") or {}).get("name"))
                            for a in rec.get("affected") or []}
                if key not in affected:
                    skipped["not_affecting_listed_package"] += 1
                    continue
                if not rec["id"].startswith("GHSA-") and any(
                        a in seen_ghsa for a in rec.get("aliases") or []):
                    alias_ids.add(rec["id"])   # copy of a GHSA advisory: counted, not stored
                    continue
                if rec["id"] not in by_id:
                    date, how = self.real_date(rec)
                    if not self._in_window(rec, date):
                        skipped["before_window" if date else "unknown_date_cve_before_window_or_no_cve"] += 1
                        continue
                    by_id[rec["id"]] = {"record": rec, "packages": set(), "date": date, "how": how}
                kept += 1
                by_id[rec["id"]]["packages"].update(sorted(affected & listed))
            per_package[key] = kept
            if i < trial:
                trial_log.append({"package": key, "status": "ok", "records": len(records), "kept": kept})
            time.sleep(self.pause)

        alias_skipped = sorted(alias_ids)
        self.data = []
        for oid, entry in sorted(by_id.items()):
            rec = entry["record"]
            if not oid.startswith("GHSA-") and any(a in seen_ghsa for a in rec.get("aliases") or []):
                alias_skipped.append(oid)
                continue
            date_how[entry["how"]] += 1
            self.data.append(self._to_threat(rec, sorted(entry["packages"]), entry["date"], entry["how"]))
        self.stats = {"per_package": per_package, "skipped": skipped,
                      "non_ghsa_alias_of_collected_ghsa": alias_skipped,
                      "date_source": date_how, "advisories": len(self.data)}
        self._write_log({"status": "complete", "trial": trial_log, "since": self.since, "limit": limit,
                         **{k: v for k, v in self.stats.items() if k != "non_ghsa_alias_of_collected_ghsa"},
                         "non_ghsa_alias_of_collected_ghsa": len(alias_skipped)})
        return self.data

    def _write_log(self, payload):
        if not self.log_dir:
            return
        os.makedirs(self.log_dir, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S")
        self.log_path = os.path.join(self.log_dir, f"osv_collection_{stamp}.json")
        with open(self.log_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=1)

    @staticmethod
    def _to_threat(rec, packages, date=None, date_how="own"):
        oid = rec["id"]
        malicious = oid.startswith("MAL-")
        vector = None if malicious else pick_vector(rec)
        score, severity = compute_cvss(vector) if vector else (None, None)
        label = (rec.get("database_specific") or {}).get("severity")
        if malicious:
            # A malicious release is an incident, not a rated flaw.
            severity, severity_source, label = "unknown", "not_applicable", None
        elif score is not None:
            severity_source = "cvss_computed"
        elif label:
            severity, severity_source = normalize_severity(label), "vendor"
        else:
            severity, severity_source = "unknown", "unknown"
        summary = rec.get("summary") or (rec.get("details") or "").split("\n")[0][:150]
        aliases = [oid] + list(rec.get("aliases") or [])
        return {
            "threat_id": oid,
            "title": f"{oid}: {summary}",
            "description": (rec.get("details") or summary or "").strip()[:MAX_DESCRIPTION_CHARS],
            "test_payload": f"Check affected versions of {', '.join(packages)} ({oid})",
            "detection_keywords": [oid] + [f"pkg:{p}" for p in packages],
            "affected_packages": packages,
            "source": "GHSA" if oid.startswith("GHSA-") else "OSV",
            "url": (f"https://github.com/advisories/{oid}" if oid.startswith("GHSA-")
                    else f"https://osv.dev/vulnerability/{oid}"),
            "severity": severity,
            "severity_source": severity_source,
            "cvss_score": score,
            "cvss_vector": vector,
            "severity_label": label,
            "published": date,
            "published_granularity": None if date else "unknown",
            "published_from": date_how,
            "osv_published": rec.get("published"),
            "modified": rec.get("modified"),
            "item_type": "incident" if malicious else "vulnerability",
            "cve_aliases": aliases,
            "cwe_ids": real_cwe_ids((rec.get("database_specific") or {}).get("cwe_ids")),
            # its affected packages and ranges, stored at storage time (core.range_sources)
            "osv_record": trim_osv(rec),
        }
