"""
Vague D1 part 4 - product / vendor / product_source of real rows.

Where the product comes from, in this order (core.classification_rules):
    GHSA, OSV     the affected package already stored ('pkg:' keywords)    -> package (no network)
    GitHub        owner/repository of the row URL                          -> repo    (no network)
    NVD, CVE, EUVD
                  NVD API by CVE id, vulnerable CPEs of the configurations -> cpe
                  fallback when NVD has no CPE yet (not analysed):
                  CVE Services API https://cveawg.mitre.org/api/cve/<CVE>,
                  first 'affected' vendor/product of the CNA container      -> cna
                  EUVD: its single CVE alias, as reload_cwe_2026_12.py.
Published values are kept as published (CPE 'copilot_command_line_interface'
and CNA 'copilot-cli' are not merged). A row with nothing found keeps
product NULL and the reason is logged.

Rules (as every D1 back-fill): dry run by default and read-only; a live
trial on --trial ids per lookup kind (nvd, cna) runs first, any error there
stops the run; --apply makes a backup and writes product, vendor,
product_source only where product IS NULL (idempotent), with a JSON log.
Synthetic rows are never touched. NVD_API_KEY is never printed.

--cache <file.json>: lookups already made ({"nvd": {CVE: [cpes]}, "cna":
{CVE: [vendor, product] | null}}); new ones are added, so a dry run followed
by --apply calls each id once.

    python scripts/maintenance/reload_product_2026_12.py [--apply] [--cache FILE] [--trial 3]
"""

import argparse
import json
import os
import sqlite3
import sys
import time
from datetime import datetime

import requests

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db  # noqa: E402
from core.classification_rules import product_from_cna, product_from_cpes, product_from_row  # noqa: E402

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CNA_URL = "https://cveawg.mitre.org/api/cve/{}"
SOURCES = ("NVD", "CVE", "EUVD", "GHSA", "OSV", "GitHub")


def _cve_of(threat_id, source, aliases):
    if source in ("NVD", "CVE"):
        cve = threat_id[4:] if threat_id.startswith("NVD-") else threat_id
        return cve if cve.startswith("CVE-") else None
    cves = sorted({a for a in aliases if isinstance(a, str) and a.startswith("CVE-")})
    return cves[0] if len(cves) == 1 else None


def plan_rows(conn):
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT id, threat_id, source, cve_aliases, detection_keywords, test_payload, url FROM threats "
        f"WHERE COALESCE(is_synthetic, 0) = 0 AND source IN ({','.join('?' * len(SOURCES))}) "
        "AND product IS NULL ORDER BY id", SOURCES).fetchall()
    plan = []
    for r in rows:
        r = dict(r)
        if r["source"] in ("GHSA", "OSV", "GitHub"):
            plan.append({**r, "kind": "offline", "lookup": None})
            continue
        try:
            aliases = json.loads(r["cve_aliases"]) if r["cve_aliases"] else []
        except ValueError:
            aliases = []
        plan.append({**r, "kind": "nvd", "lookup": _cve_of(r["threat_id"], r["source"], aliases)})
    return plan


class Fetcher:
    def __init__(self, get, api_key, pause_nvd, pause_cna, sleep=time.sleep):
        self.get, self.key, self.sleep = get, api_key, sleep
        self.pause = {"nvd": pause_nvd, "cna": pause_cna}

    def __call__(self, kind, cve):
        last = None
        for attempt in range(3):
            try:
                if kind == "nvd":
                    r = self.get(NVD_URL, params={"cveId": cve},
                                 headers={"apiKey": self.key} if self.key else {}, timeout=30)
                    r.raise_for_status()
                    vulns = r.json().get("vulnerabilities") or []
                    if not vulns:
                        return {"status": "not_found"}
                    c = vulns[0].get("cve", {})
                    cpes = [m.get("criteria") for cf in c.get("configurations", []) for n in cf.get("nodes", [])
                            for m in n.get("cpeMatch", []) if m.get("vulnerable") and m.get("criteria")]
                    return {"status": "ok", "cpes": cpes, "nvd_status": c.get("vulnStatus")}
                r = self.get(CNA_URL.format(cve), timeout=30)
                if getattr(r, "status_code", 200) == 404:
                    return {"status": "not_found"}
                r.raise_for_status()
                hit = product_from_cna(r.json())
                return {"status": "ok", "cna": list(hit) if hit else None}
            except Exception as e:  # network / rate limit: retry, then give up on this id
                last = type(e).__name__
                self.sleep(6 * (attempt + 1))
            finally:
                self.sleep(self.pause[kind])
        return {"status": "error", "error": last}


def reload_product(db_path, apply=False, get=requests.get, api_key=None, cache_path=None, trial=3,
                   pause_nvd=0.7, pause_cna=0.3, log_dir=None, sleep=time.sleep):
    ro = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    plan = plan_rows(ro)
    ro.close()
    cache = {"nvd": {}, "cna": {}}
    if cache_path and os.path.exists(cache_path):
        with open(cache_path, encoding="utf-8") as f:
            cache.update(json.load(f))
    fetch = Fetcher(get, api_key, pause_nvd, pause_cna, sleep)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report = {"db": db_path, "mode": "apply" if apply else "dry-run", "selected": len(plan),
              "cache": cache_path, "trial": [], "counts": {}, "results": []}

    def lookup(kind, cve, live_only=False):
        if not live_only and cve in cache[kind]:
            v = cache[kind][cve]
            return {"status": "ok", kind if kind == "cna" else "cpes": v, "from": "cache"}
        res = fetch(kind, cve)
        res["from"] = "live"
        if res["status"] == "ok":
            cache[kind][cve] = res["cna"] if kind == "cna" else res["cpes"]
        return res

    def resolve(p, live_only=False):
        if p["kind"] == "offline":
            hit = product_from_row(p)
            return ({"status": "ok", "vendor": hit[0], "product": hit[1], "product_source": hit[2], "from": "row"}
                    if hit else {"status": "none", "why": "no package / repository in the row"})
        if not p["lookup"]:
            return {"status": "no_lookup_id", "why": "EUVD without exactly one CVE alias"
                    if p["source"] == "EUVD" else "no CVE id"}
        n = lookup("nvd", p["lookup"], live_only)
        if n["status"] == "error":
            return {"status": "error", "step": "nvd", "error": n.get("error")}
        hit = product_from_cpes(n.get("cpes")) if n["status"] == "ok" else None
        if hit:
            return {"status": "ok", "vendor": hit[0], "product": hit[1], "product_source": "cpe", "from": n["from"]}
        c = lookup("cna", p["lookup"], live_only)
        if c["status"] == "error":
            return {"status": "error", "step": "cna", "error": c.get("error")}
        if c["status"] == "ok" and c.get("cna"):
            return {"status": "ok", "vendor": c["cna"][0], "product": c["cna"][1], "product_source": "cna",
                    "from": c["from"], "nvd": n.get("nvd_status") or n["status"]}
        return {"status": "none", "why": "no CPE in NVD and no affected product in the CNA record"}

    # Trial: live calls only, the first `trial` CVE ids, then `trial` CNA fallbacks.
    done_nvd = done_cna = 0
    for p in plan:
        if p["kind"] != "nvd" or not p["lookup"]:
            continue
        if done_nvd < trial:
            done_nvd += 1
            res = resolve(p, live_only=True)
            report["trial"].append({"threat_id": p["threat_id"], "lookup": p["lookup"], **res})
            done_cna += res.get("product_source") == "cna"
        elif done_cna < trial:
            n = lookup("nvd", p["lookup"])
            if n["status"] == "ok" and not product_from_cpes(n.get("cpes")):
                done_cna += 1
                res = resolve(p, live_only=False)
                report["trial"].append({"threat_id": p["threat_id"], "lookup": p["lookup"], **res})
        if done_nvd >= trial and done_cna >= trial:
            break
    if any(t["status"] == "error" for t in report["trial"]):
        report["status"] = "aborted_after_trial"
        return _finish(report, log_dir, stamp, cache, cache_path)

    for p in plan:
        res = resolve(p)
        report["results"].append({"id": p["id"], "threat_id": p["threat_id"], "source": p["source"],
                                  "lookup": p["lookup"], **res})
    counts = {}
    for r in report["results"]:
        key = r["product_source"] if r["status"] == "ok" else r["status"]
        counts[key] = counts.get(key, 0) + 1
    report["counts"] = counts
    to_write = [(r["product"], r["vendor"], r["product_source"], r["id"])
                for r in report["results"] if r["status"] == "ok"]
    report["to_write"] = len(to_write)

    if apply and to_write:
        backup = os.path.join(os.path.dirname(os.path.abspath(db_path)), f"threats_before_product_{stamp}.bak")
        backup = backup_db(db_path, backup)
        report["backup"] = backup
        conn = sqlite3.connect(db_path)
        conn.executemany("UPDATE threats SET product = ?, vendor = ?, product_source = ? "
                         "WHERE id = ? AND product IS NULL", to_write)
        report["written"] = conn.total_changes
        conn.commit()
        conn.close()
    report["status"] = "applied" if apply else "dry-run"
    return _finish(report, log_dir, stamp, cache, cache_path)


def _finish(report, log_dir, stamp, cache, cache_path):
    if cache_path:
        with open(cache_path, "w", encoding="utf-8") as f:
            json.dump(cache, f)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
        report["log"] = _unique(os.path.join(log_dir, f"product_reload_{stamp}.json"))
        with open(report["log"], "w", encoding="utf-8") as f:
            json.dump(report, f, indent=1, ensure_ascii=False)
    return report


def _unique(path):
    """Never overwrite a log: two runs in the same second get _2, _3..."""
    base, n = path[:-len(".json")], 2
    while os.path.exists(path):
        path, n = f"{base}_{n}.json", n + 1
    return path


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--cache")
    ap.add_argument("--trial", type=int, default=3)
    args = ap.parse_args()
    from dotenv import load_dotenv
    load_dotenv(os.path.join(ROOT, "config", ".env.local"), override=False)
    rep = reload_product(args.db, apply=args.apply, api_key=os.environ.get("NVD_API_KEY"), cache_path=args.cache,
                         trial=args.trial, log_dir=os.path.join(ROOT, "logs"))
    print(f"PRODUCT RELOAD - {rep['mode'].upper()} - {rep['status']} - selected {rep['selected']}")
    for t in rep["trial"]:
        print(f"  trial {t['threat_id']:24} {t['status']:8} {t.get('product_source', '')} "
              f"{t.get('vendor')} / {t.get('product')} {t.get('error', '')}")
    for k, v in sorted(rep.get("counts", {}).items()):
        print(f"  {k:16} {v}")
    print(f"  to write {rep.get('to_write', 0)}, written {rep.get('written', 0)}")
    if rep.get("backup"):
        print(f"Backup: {rep['backup']}")
    print(f"Log: {rep.get('log')}")


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _rc = locked_main(main, "reload_product_2026_12", only_with="--apply")
    _sys.exit(EXIT_LOCKED if _rc == EXIT_LOCKED else 0)
