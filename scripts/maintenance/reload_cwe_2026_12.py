"""
Vague D1 part 4 - reload the CWE ids of real rows into threats.cwe_ids.

The scrapers dropped the CWE until 2026-12-12; this script fetches it back,
by identifier, from the source that publishes it:
    NVD, CVE  https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>  -> cve.weaknesses
    GHSA, OSV https://api.osv.dev/v1/vulns/<id>                             -> database_specific.cwe_ids
    EUVD      no CWE field: the record's single CVE alias, looked up in NVD
Stored as a JSON list of real CWE ids (NVD-CWE-noinfo / NVD-CWE-Other are
dropped); [] = looked up, none published. A row with nothing to look up
(EUVD without exactly one CVE alias, PYSEC/GO/MAL ids unknown to OSV...)
keeps cwe_ids NULL and the reason is logged.

Rules (as every D1 back-fill): dry run by default and read-only (not even
the schema); a live trial on --trial ids per lookup kind runs first and is
logged, any error there stops the run before the full pass; --apply makes
a backup, adds the Vague D1 part 4 columns if missing, writes only where
cwe_ids IS NULL (idempotent) and logs every row. Synthetic rows are never
touched. NVD_API_KEY (environment or config/.env.local) is never printed.

--cache <file.json>: responses already fetched (threat_id -> {"cwes": [...]}),
e.g. by the read-only audit of the same day; new lookups are added to it, so
a dry run followed by --apply fetches each id once. Each row's log entry
says whether it came from the cache or a live call.

    python scripts/maintenance/reload_cwe_2026_12.py [--apply] [--cache FILE] [--trial 3]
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
from core.data_quality import ensure_columns, real_cwe_ids  # noqa: E402

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_URL = "https://api.osv.dev/v1/vulns/{}"
SOURCES = ("NVD", "CVE", "GHSA", "OSV", "EUVD")


def _cve_of(threat_id, source, aliases):
    if source in ("NVD", "CVE"):
        cve = threat_id[4:] if threat_id.startswith("NVD-") else threat_id
        return cve if cve.startswith("CVE-") else None
    cves = sorted({a for a in aliases if isinstance(a, str) and a.startswith("CVE-")})
    return cves[0] if len(cves) == 1 else None


def plan_rows(conn, has_col):
    rows = conn.execute(
        "SELECT id, threat_id, source, cve_aliases FROM threats WHERE COALESCE(is_synthetic, 0) = 0 "
        f"AND source IN ({','.join('?' * len(SOURCES))})" + (" AND cwe_ids IS NULL" if has_col else "")
        + " ORDER BY id", SOURCES).fetchall()
    plan = []
    for rid, tid, src, aliases in rows:
        try:
            aliases = json.loads(aliases) if aliases else []
        except ValueError:
            aliases = []
        if src in ("GHSA", "OSV"):
            plan.append({"id": rid, "threat_id": tid, "source": src, "kind": "osv", "lookup": tid})
        else:
            cve = _cve_of(tid, src, aliases)
            kind = "euvd" if src == "EUVD" else "nvd"
            plan.append({"id": rid, "threat_id": tid, "source": src, "kind": kind, "lookup": cve})
    return plan


class Fetcher:
    def __init__(self, get, api_key, pause_nvd, pause_other, sleep=time.sleep):
        self.get, self.key, self.sleep = get, api_key, sleep
        self.pause = {"nvd": pause_nvd, "euvd": pause_nvd, "osv": pause_other}

    def __call__(self, kind, ident):
        last = None
        for attempt in range(3):
            try:
                if kind in ("nvd", "euvd"):
                    r = self.get(NVD_URL, params={"cveId": ident},
                                 headers={"apiKey": self.key} if self.key else {}, timeout=30)
                    r.raise_for_status()
                    vulns = r.json().get("vulnerabilities") or []
                    if not vulns:
                        return {"status": "not_found"}
                    cve = vulns[0].get("cve", {})
                    vals = [d.get("value") for w in cve.get("weaknesses", []) for d in w.get("description", [])]
                    return {"status": "ok", "cwes": real_cwe_ids(vals)}
                r = self.get(OSV_URL.format(ident), timeout=30)
                if getattr(r, "status_code", 200) == 404:
                    return {"status": "not_found"}
                r.raise_for_status()
                return {"status": "ok", "cwes": real_cwe_ids((r.json().get("database_specific") or {}).get("cwe_ids"))}
            except Exception as e:  # network / rate limit: retry, then give up on this id
                last = type(e).__name__
                self.sleep(6 * (attempt + 1))
            finally:
                self.sleep(self.pause[kind])
        return {"status": "error", "error": last}


def _cache_index(cache):
    """threat_id -> cwes, plus CVE id -> cwes from NVD/CVE entries (for EUVD aliases)."""
    by_cve = {}
    for tid, v in cache.items():
        if "cwes" in v and v.get("found", True) is not False:
            cve = tid[4:] if tid.startswith("NVD-") else tid
            if cve.startswith("CVE-"):
                by_cve[cve] = v["cwes"]
    return by_cve


def reload_cwe(db_path, apply=False, get=requests.get, api_key=None, cache_path=None, trial=3,
               pause_nvd=0.7, pause_other=0.2, log_dir=None, sleep=time.sleep):
    ro = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    has_col = any(r[1] == "cwe_ids" for r in ro.execute("PRAGMA table_info(threats)"))
    plan = plan_rows(ro, has_col)
    ro.close()
    cache = {}
    if cache_path and os.path.exists(cache_path):
        with open(cache_path, encoding="utf-8") as f:
            cache = json.load(f)
    by_cve = _cache_index(cache)
    fetch = Fetcher(get, api_key, pause_nvd, pause_other, sleep)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report = {"db": db_path, "mode": "apply" if apply else "dry-run", "selected": len(plan),
              "cache": cache_path, "trial": [], "counts": {}, "results": []}

    def resolve(p, live_only=False):
        if not p["lookup"]:
            return {"status": "no_lookup_id", "why": "EUVD without exactly one CVE alias"
                    if p["kind"] == "euvd" else "no CVE id"}
        if not live_only:
            hit = cache.get(p["threat_id"]) if p["kind"] != "euvd" else None
            if hit is not None and "cwes" in hit and hit.get("found", True) is not False:
                return {"status": "ok", "cwes": real_cwe_ids(hit["cwes"]), "from": "cache"}
            if p["kind"] == "euvd" and p["lookup"] in by_cve:
                return {"status": "ok", "cwes": real_cwe_ids(by_cve[p["lookup"]]), "from": "cache"}
        res = fetch("nvd" if p["kind"] == "euvd" else p["kind"], p["lookup"])
        res["from"] = "live"
        if res["status"] == "ok":
            cache[p["threat_id"] if p["kind"] != "euvd" else f"NVD-{p['lookup']}"] = {"cwes": res["cwes"]}
            if p["kind"] in ("nvd", "euvd"):
                by_cve[p["lookup"]] = res["cwes"]
        return res

    # Trial: live calls only, the first `trial` ids of each lookup kind.
    seen = {}
    for p in plan:
        if p["lookup"] and seen.get(p["kind"], 0) < trial:
            seen[p["kind"]] = seen.get(p["kind"], 0) + 1
            res = resolve(p, live_only=True)
            report["trial"].append({"threat_id": p["threat_id"], "kind": p["kind"], "lookup": p["lookup"], **res})
    if any(t["status"] == "error" for t in report["trial"]):
        report["status"] = "aborted_after_trial"
        return _finish(report, log_dir, stamp, cache, cache_path)

    for p in plan:
        res = resolve(p)
        report["results"].append({"id": p["id"], "threat_id": p["threat_id"], "source": p["source"],
                                  "lookup": p["lookup"], **res})
    counts = {}
    for r in report["results"]:
        key = r["status"] if r["status"] != "ok" else ("with_cwe" if r["cwes"] else "none_published")
        counts[key] = counts.get(key, 0) + 1
    report["counts"] = counts
    to_write = [(json.dumps(r["cwes"]), r["id"]) for r in report["results"] if r["status"] == "ok"]
    report["to_write"] = len(to_write)

    if apply and to_write:
        backup = os.path.join(os.path.dirname(os.path.abspath(db_path)), f"threats_before_cwe_{stamp}.bak")
        backup = backup_db(db_path, backup)
        report["backup"] = backup
        conn = sqlite3.connect(db_path)
        ensure_columns(conn)
        conn.executemany("UPDATE threats SET cwe_ids = ? WHERE id = ? AND cwe_ids IS NULL", to_write)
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
        report["log"] = os.path.join(log_dir, f"cwe_reload_{stamp}.json")
        with open(report["log"], "w", encoding="utf-8") as f:
            json.dump(report, f, indent=1, ensure_ascii=False)
    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--cache")
    ap.add_argument("--trial", type=int, default=3)
    args = ap.parse_args()
    from dotenv import load_dotenv
    load_dotenv(os.path.join(ROOT, "config", ".env.local"), override=False)
    rep = reload_cwe(args.db, apply=args.apply, api_key=os.environ.get("NVD_API_KEY"), cache_path=args.cache,
                     trial=args.trial, log_dir=os.path.join(ROOT, "logs"))
    print(f"CWE RELOAD - {rep['mode'].upper()} - {rep['status']} - selected {rep['selected']}")
    for t in rep["trial"]:
        print(f"  trial {t['kind']:4} {t['threat_id']:24} {t['status']:10} {t.get('cwes', t.get('error', ''))}")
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
    _rc = locked_main(main, "reload_cwe_2026_12", only_with="--apply")
    _sys.exit(EXIT_LOCKED if _rc == EXIT_LOCKED else 0)
