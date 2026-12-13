"""
Rows with a CVSS base score of exactly 0.0 published as "NONE" (NVD) or
computed from a vector with no impact (OSV/GHSA): severity "none", not
"unknown" (Vague D1 part 5, 2026-12-13).

Until 2026-12-13, normalize_severity turned NVD's "NONE" into "unknown" while
the NVD scraper had already set severity_source "cvss": rows with score 0.0,
severity "unknown", source "cvss". The rule is fixed in core.data_quality
(SEVERITY_SCALE has "none", coherent_severity); this script corrects the rows
stored before.

Written, on real rows only (never synthetic ones), with cvss_score = 0.0 and
severity_source cvss / cvss_computed:
- severity -> "none" (the official value is kept: cvss_score stays 0.0);
- for NVD rows, cvss_vector and severity_label as NVD publishes them, only
  where they are empty (--no-fetch: no network, severity only).

DRY-RUN BY DEFAULT (read-only). --apply: backup through the SQLite backup
API (data/threats_before_severity_none_<ts>.bak), then the changes, a JSON
log in logs/; a second run selects nothing. NVD_API_KEY (environment or
config/.env.local) is never printed.

    python scripts/maintenance/severity_none_2026_12.py [--apply] [--no-fetch]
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
from scrapers.nvd_scraper import NVDScraper  # noqa: E402

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SELECT = ("SELECT id, threat_id, source, severity, severity_source, cvss_score, cvss_vector, severity_label "
          "FROM threats WHERE COALESCE(is_synthetic, 0) = 0 AND cvss_score = 0.0 "
          "AND severity_source IN ('cvss', 'cvss_computed') AND severity != 'none' ORDER BY id")


def fetch_nvd(cve_id, get=requests.get, api_key=None, sleep=time.sleep):
    """(vector, label) as NVD publishes them for this CVE, or an error status."""
    try:
        r = get(NVD_URL, params={"cveId": cve_id}, headers={"apiKey": api_key} if api_key else {}, timeout=30)
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities") or []
        if not vulns:
            return {"status": "not_found"}
        vector, label = NVDScraper._vector_and_label(vulns[0].get("cve", {}))
        score, _ = NVDScraper._cvss(vulns[0].get("cve", {}))
        return {"status": "ok", "vector": vector, "label": label, "score": score}
    except Exception as e:  # network / rate limit: severity is still corrected
        return {"status": "error", "error": type(e).__name__}
    finally:
        sleep(0.7 if api_key else 6.5)


def run(db_path, apply=False, fetch=True, get=requests.get, api_key=None, sleep=time.sleep, log_dir=None):
    ro = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    ro.row_factory = sqlite3.Row
    rows = [dict(r) for r in ro.execute(SELECT)]
    ro.close()
    results = []
    for r in rows:
        new = {"severity": "none"}
        nvd = None
        if fetch and r["source"] == "NVD" and r["threat_id"].startswith("NVD-CVE-"):
            nvd = fetch_nvd(r["threat_id"][len("NVD-"):], get=get, api_key=api_key, sleep=sleep)
            if nvd["status"] == "ok" and nvd.get("score") == 0.0:
                if not r["cvss_vector"] and nvd.get("vector"):
                    new["cvss_vector"] = nvd["vector"]
                if not r["severity_label"] and nvd.get("label"):
                    new["severity_label"] = nvd["label"]
        results.append({"id": r["id"], "threat_id": r["threat_id"], "source": r["source"],
                        "severity_source": r["severity_source"], "cvss_score": r["cvss_score"],
                        "before": {k: r[k] for k in ("severity", "cvss_vector", "severity_label")},
                        "after": new, "nvd": nvd})
    report = {"db": db_path, "mode": "apply" if apply else "dry-run", "selected": len(results), "results": results}
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if apply and results:
        report["backup"] = backup_db(db_path, os.path.join(os.path.dirname(os.path.abspath(db_path)),
                                                           f"threats_before_severity_none_{stamp}.bak"))
        conn = sqlite3.connect(db_path)
        written = 0
        for x in results:
            cols = list(x["after"])
            # Guards: the row is still the one selected; vector / label only where empty.
            cur = conn.execute(
                f"UPDATE threats SET {', '.join(c + ' = ?' for c in cols)} WHERE id = ? AND cvss_score = 0.0 "
                f"AND severity_source IN ('cvss', 'cvss_computed') AND severity != 'none' "
                f"AND COALESCE(is_synthetic, 0) = 0"
                + ("".join(f" AND {c} IS NULL" for c in cols if c != "severity")),
                [x["after"][c] for c in cols] + [x["id"]])
            written += cur.rowcount
        conn.commit()
        conn.close()
        report["written"] = written
    report["status"] = "applied" if apply else "dry-run"
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
        path, n = os.path.join(log_dir, f"severity_none_{stamp}.json"), 2
        while os.path.exists(path):
            path, n = os.path.join(log_dir, f"severity_none_{stamp}_{n}.json"), n + 1
        report["log"] = path
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=1, ensure_ascii=False)
    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--no-fetch", action="store_true", help="no NVD lookup: severity only")
    args = ap.parse_args()
    from dotenv import load_dotenv
    load_dotenv(os.path.join(ROOT, "config", ".env.local"), override=False)
    rep = run(args.db, apply=args.apply, fetch=not args.no_fetch, api_key=os.environ.get("NVD_API_KEY"),
              log_dir=os.path.join(ROOT, "logs"))
    print(f"SEVERITY NONE - {rep['mode'].upper()} - selected {rep['selected']}, written {rep.get('written', 0)}")
    for x in rep["results"]:
        nvd = (x["nvd"] or {}).get("status", "-")
        print(f"  {x['threat_id']:24} {x['source']:5} {x['severity_source']:13} score {x['cvss_score']} "
              f"before {x['before']} -> {x['after']} (NVD: {nvd})")
    if rep.get("backup"):
        print(f"Backup: {rep['backup']}")
    print(f"Log: {rep.get('log')}")


if __name__ == "__main__":
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _rc = locked_main(main, "severity_none_2026_12", only_with="--apply")
    sys.exit(EXIT_LOCKED if _rc == EXIT_LOCKED else 0)
