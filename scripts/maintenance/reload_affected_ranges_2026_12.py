"""
Vague E step 1: one-time load of affected version ranges, then coverage
measured on the WHOLE database (not an extrapolation).

    python scripts/maintenance/reload_affected_ranges_2026_12.py                 # fetch + dry run
    python scripts/maintenance/reload_affected_ranges_2026_12.py --no-fetch      # dry run from the cache
    python scripts/maintenance/reload_affected_ranges_2026_12.py --sample 20     # small trial
    python scripts/maintenance/reload_affected_ranges_2026_12.py --apply         # writes (with approval only)

Fetch (network, read-only for the database): the source records go to a
resumable cache, data/range_cache/{osv,nvd,cna}.jsonl - one line per record,
an interrupted fetch starts again where it stopped; an id that failed is
retried next time. OSV: one query per listed package (config/
osv_ai_packages.json), then /v1/vulns/<id> for a stored OSV row not found
that way. NVD and CNA: one call per distinct CVE of the real vulnerability
rows (NVD_API_KEY used if set, never printed).

Dry run (default): ranges computed in memory (core.affected_ranges), a JSON
report in logs/ with the coverage by row source and by product, over every
real vulnerability row and over the default view. Nothing is written to
the database.

Attachment: OSV ranges go to the stored row of the record (GHSA-, PYSEC-,
GO- id). NVD and CNA ranges of a CVE go to its NVD row if there is one,
otherwise to the reference row of its duplicate group. A row inherits the
ranges of its group when it is evaluated (same canonical_id), so coverage
here counts a row as covered when its group has a structured range.

--apply, under the write lock: backup (core.db_backup), CREATE TABLE IF NOT
EXISTS affected_ranges, a small trial first (the ranges of --trial threats
spread over the list, inserted and read back, listed in the log), then
INSERT OR IGNORE of everything by (threat_id, source, range_key), JSON log,
then a second pass that must insert 0. Nothing is deleted or
updated. Advisory statuses (rejected / withdrawn) found in the records are
reported only: they are step 2.
"""

import argparse
import json
import os
import sqlite3
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core import affected_ranges as AR  # noqa: E402
from core.db_backup import backup_db  # noqa: E402
from core.write_lock import locked_main  # noqa: E402

DEFAULT_DB = os.path.join(ROOT, "data", "threats.db")
CACHE_DIR = os.path.join(ROOT, "data", "range_cache")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CNA_URL = "https://cveawg.mitre.org/api/cve/{}"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{}"
OSV_SOURCES = ("GHSA", "OSV")
REAL_VULN = "COALESCE(is_synthetic, 0) = 0 AND item_type = 'vulnerability'"


# ------------------------------------------------------------ targets

def targets(conn):
    """-> (osv ids {threat_id}, cve -> threat_id the CVE's ranges attach to)."""
    osv = {r[0] for r in conn.execute(
        f"SELECT threat_id FROM threats WHERE {REAL_VULN} AND source IN ('GHSA', 'OSV')")}
    attach = {}
    rows = conn.execute(
        f"SELECT canonical_id, threat_id, source, duplicate_of, id FROM threats "
        f"WHERE {REAL_VULN} AND canonical_id LIKE 'CVE-%' ORDER BY id").fetchall()
    by_cve = defaultdict(list)
    for cve, tid, src, dup, rid in rows:
        by_cve[cve].append((tid, src, dup, rid))
    for cve, members in by_cve.items():
        nvd = [m for m in members if m[1] == "NVD"]
        ref = [m for m in members if m[2] is None]
        attach[cve] = (nvd or ref or members)[0][0]
    return osv, attach


# ------------------------------------------------------------ cache

class Cache:
    """Append-only JSONL per source: {"id": ..., "record": ... | "missing": true}."""

    def __init__(self, directory, kind):
        os.makedirs(directory, exist_ok=True)
        self.path = os.path.join(directory, f"{kind}.jsonl")
        self.data = {}
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        e = json.loads(line)
                        self.data[e["id"]] = e
        self._f = open(self.path, "a", encoding="utf-8")

    def put(self, ident, record=None, missing=False):
        e = {"id": ident, "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        if missing:
            e["missing"] = True
        else:
            e["record"] = record
        self.data[ident] = e
        self._f.write(json.dumps(e, ensure_ascii=False) + "\n")
        self._f.flush()

    def close(self):
        self._f.close()


def _trim_nvd(cve):
    # metrics and weaknesses too: the same records serve step 2 (advisory updates)
    return {k: cve.get(k) for k in ("id", "vulnStatus", "published", "lastModified", "configurations",
                                    "metrics", "weaknesses")}


def _trim_cna(rec):
    meta = rec.get("cveMetadata") or {}
    cna = ((rec.get("containers") or {}).get("cna")) or {}
    kept = {"affected": cna.get("affected") or []}
    if (meta.get("state") or "").upper() == "REJECTED":
        # the reason may name the CVE to use instead (core.advisory_updates.designated_cve)
        kept.update(rejectedReasons=cna.get("rejectedReasons") or [], replacedBy=cna.get("replacedBy") or [])
    return {"cveMetadata": {k: meta.get(k) for k in ("cveId", "state", "dateUpdated")},
            "containers": {"cna": kept}}


def fetch(osv_ids, cves, cache_dir, get, post, nvd_key=None, pause_nvd=0.7, pause_cna=0.3, sleep=time.sleep,
          out=print, kinds=("osv", "nvd", "cna")):
    """Fill the caches; returns {kind: {"fetched", "missing", "errors"}}."""
    stats = {k: Counter() for k in ("osv", "nvd", "cna")}
    # OSV: by package, then the rest one by one
    osv = Cache(cache_dir, "osv")
    try:
        missing_osv = sorted(i for i in osv_ids if i not in osv.data) if "osv" in kinds else []
        if missing_osv:
            from scrapers.osv_scraper import OSVScraper
            scraper = OSVScraper(post=post)
            for pkg in scraper.packages:
                try:
                    for rec in scraper.query_package(pkg["name"], pkg["ecosystem"]):
                        if rec.get("id") in osv_ids and rec["id"] not in osv.data:
                            osv.put(rec["id"], rec)
                            stats["osv"]["fetched"] += 1
                except Exception as e:  # noqa: BLE001 - one package
                    stats["osv"]["errors"] += 1
                    out(f"   OSV package {pkg.get('name')}: {type(e).__name__}")
                sleep(0.2)
            for oid in sorted(i for i in osv_ids if i not in osv.data):
                try:
                    r = get(OSV_VULN_URL.format(oid), timeout=30)
                    if r.status_code == 404:
                        osv.put(oid, missing=True)
                        stats["osv"]["missing"] += 1
                    else:
                        r.raise_for_status()
                        osv.put(oid, r.json())
                        stats["osv"]["fetched"] += 1
                except Exception:  # noqa: BLE001
                    stats["osv"]["errors"] += 1
                sleep(0.2)
    finally:
        osv.close()
    for kind, url, pause, trim in (("nvd", None, pause_nvd, _trim_nvd), ("cna", CNA_URL, pause_cna, _trim_cna)):
        if kind not in kinds:
            continue
        cache = Cache(cache_dir, kind)
        try:
            todo = sorted(c for c in cves if c not in cache.data)
            out(f"   {kind.upper()}: {len(cves) - len(todo)} in the cache, {len(todo)} to fetch")
            for n, cve in enumerate(todo, 1):
                try:
                    if kind == "nvd":
                        r = get(NVD_URL, params={"cveId": cve}, headers={"apiKey": nvd_key} if nvd_key else {},
                                timeout=30)
                        r.raise_for_status()
                        vulns = r.json().get("vulnerabilities") or []
                        if vulns:
                            cache.put(cve, trim(vulns[0].get("cve") or {}))
                            stats[kind]["fetched"] += 1
                        else:
                            cache.put(cve, missing=True)
                            stats[kind]["missing"] += 1
                    else:
                        r = get(url.format(cve), timeout=30)
                        if r.status_code == 404:
                            cache.put(cve, missing=True)
                            stats[kind]["missing"] += 1
                        else:
                            r.raise_for_status()
                            cache.put(cve, trim(r.json()))
                            stats[kind]["fetched"] += 1
                except Exception:  # noqa: BLE001 - retried at the next run
                    stats[kind]["errors"] += 1
                if n % 250 == 0:
                    out(f"   {kind.upper()}: {n}/{len(todo)}")
                sleep(pause)
        finally:
            cache.close()
    return {k: dict(v) for k, v in stats.items()}


# ------------------------------------------------------------ ranges

def compute(osv_ids, attach, cache_dir, collected_at):
    """-> (rows to insert, statuses {threat_id or cve: status})."""
    rows, statuses = [], {}
    caches = {k: Cache(cache_dir, k) for k in ("osv", "nvd", "cna")}
    try:
        for oid in sorted(osv_ids):
            e = caches["osv"].data.get(oid)
            if e and e.get("record"):
                rec = e["record"]
                if rec.get("withdrawn"):
                    statuses[oid] = "withdrawn"
                rows += [{**r, "threat_id": oid} for r in AR.from_osv(rec)]
        for cve, tid in sorted(attach.items()):
            e = caches["nvd"].data.get(cve)
            if e and e.get("record"):
                if (e["record"].get("vulnStatus") or "").lower() == "rejected":
                    statuses[cve] = "rejected"
                rows += [{**r, "threat_id": tid} for r in AR.from_nvd(e["record"])]
            e = caches["cna"].data.get(cve)
            if e and e.get("record"):
                if ((e["record"].get("cveMetadata") or {}).get("state") or "").upper() == "REJECTED":
                    statuses[cve] = "rejected"
                rows += [{**r, "threat_id": tid} for r in AR.from_cna(e["record"])]
    finally:
        for c in caches.values():
            c.close()
    seen, unique = set(), []
    for r in rows:
        k = (r["threat_id"], r["source"], r["range_key"])
        if k not in seen:
            seen.add(k)
            unique.append({**r, "collected_at": collected_at})
    return unique, statuses


def coverage(conn, rows, view_where=None):
    """Coverage of the real vulnerability rows: a row is covered when its
    duplicate group (or itself, with no canonical_id) has a structured
    range. By row source and by product; also over the default view."""
    by_tid = defaultdict(list)
    for r in rows:
        by_tid[r["threat_id"]].append(r)
    data = conn.execute(f"SELECT threat_id, source, canonical_id, product, vendor FROM threats "
                        f"WHERE {REAL_VULN}").fetchall()
    group_struct, group_any = defaultdict(bool), defaultdict(bool)
    for tid, _src, cid, _p, _v in data:
        key = cid or tid
        rs = by_tid.get(tid, [])
        group_any[key] |= bool(rs)
        group_struct[key] |= any(AR.is_structured(r) for r in rs)
    in_view = None
    if view_where:
        in_view = {r[0] for r in conn.execute(f"SELECT threat_id FROM threats WHERE {view_where}")}

    def summarize(selected):
        total = Counter()
        covered = Counter()
        text_only = Counter()
        prod_total, prod_cov = Counter(), Counter()
        for tid, src, cid, product, vendor in selected:
            key = cid or tid
            total[src] += 1
            if group_struct[key]:
                covered[src] += 1
            elif group_any[key]:
                text_only[src] += 1
            if product:
                p = f"{vendor or '?'} / {product}"
                prod_total[p] += 1
                prod_cov[p] += bool(group_struct[key])
        n = sum(total.values())
        c = sum(covered.values())
        return {"rows": n, "covered": c, "percent": round(100 * c / n, 1) if n else None,
                "only_unstructured": sum(text_only.values()),
                "by_source": {s: {"rows": total[s], "covered": covered[s],
                                  "percent": round(100 * covered[s] / total[s], 1),
                                  "only_unstructured": text_only[s]} for s in sorted(total, key=lambda s: -total[s])},
                "top_products": [{"product": p, "rows": prod_total[p], "covered": prod_cov[p]}
                                 for p, _ in prod_total.most_common(30)],
                "products": {"distinct": len(prod_total),
                             "fully_covered": sum(1 for p in prod_total if prod_cov[p] == prod_total[p]),
                             "not_covered": sum(1 for p in prod_total if prod_cov[p] == 0)}}

    out = {"all_real_vulnerabilities": summarize(data)}
    if in_view is not None:
        out["default_view"] = summarize([d for d in data if d[0] in in_view])
    out["ranges"] = {"rows": len(rows), "by_source": dict(Counter(r["source"] for r in rows)),
                     "by_type": dict(Counter(r["range_type"] for r in rows)),
                     "structured": sum(1 for r in rows if AR.is_structured(r))}
    return out


def insert(conn, rows) -> int:
    conn.executescript(AR.SCHEMA)
    before = conn.execute("SELECT COUNT(*) FROM affected_ranges").fetchone()[0]
    conn.executemany(f"INSERT OR IGNORE INTO affected_ranges ({', '.join(AR.COLUMNS)}) "
                     f"VALUES ({', '.join('?' for _ in AR.COLUMNS)})",
                     [tuple(r[c] for c in AR.COLUMNS) for r in rows])
    conn.commit()
    return conn.execute("SELECT COUNT(*) FROM affected_ranges").fetchone()[0] - before


# ------------------------------------------------------------ main

def run(db, apply=False, do_fetch=True, sample=None, cache_dir=CACHE_DIR, log_dir=None, get=None, post=None,
        sleep=time.sleep, out=print, kinds=("osv", "nvd", "cna"), trial=20):
    from core.views import default_view
    log_dir = log_dir or os.path.join(ROOT, "logs")
    ro = sqlite3.connect(f"file:{os.path.abspath(db)}?mode=ro", uri=True)
    try:
        osv_ids, attach = targets(ro)
    finally:
        ro.close()
    if sample:
        osv_ids = set(sorted(osv_ids)[:sample])
        attach = dict(sorted(attach.items())[:sample])
    out(f"Targets: {len(osv_ids)} OSV records, {len(attach)} CVEs")
    report = {"db": db, "apply": apply, "sample": sample, "targets": {"osv": len(osv_ids), "cves": len(attach)},
              "at": datetime.now().isoformat(timespec="seconds")}
    if do_fetch:
        if get is None or post is None:
            import requests
            get, post = get or requests.get, post or requests.post
        report["fetch"] = fetch(osv_ids, set(attach), cache_dir, get, post, os.environ.get("NVD_API_KEY"),
                                sleep=sleep, out=out, kinds=kinds)
    rows, statuses = compute(osv_ids, attach, cache_dir, datetime.now(timezone.utc).isoformat(timespec="seconds"))
    ro = sqlite3.connect(f"file:{os.path.abspath(db)}?mode=ro", uri=True)
    try:
        # before step 2 the advisory_status column does not exist: no status known, nothing to leave out
        has_status = any(r[1] == "advisory_status" for r in ro.execute("PRAGMA table_info(threats)"))
        report["coverage"] = coverage(ro, rows, default_view(include_withdrawn=not has_status).where)
        have = ro.execute("SELECT 1 FROM sqlite_master WHERE name='affected_ranges'").fetchone()
        report["already_stored"] = ro.execute("SELECT COUNT(*) FROM affected_ranges").fetchone()[0] if have else 0
    finally:
        ro.close()
    report["advisory_status_found"] = dict(Counter(statuses.values()))
    report["advisory_status_ids"] = statuses
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if apply:
        report["backup"] = backup_db(db, os.path.join(os.path.dirname(os.path.abspath(db)),
                                                      f"threats_before_ranges_{stamp}.bak"))
        conn = sqlite3.connect(db)
        try:
            if trial:
                tids = sorted({r["threat_id"] for r in rows})
                chosen = set(tids[:: max(1, len(tids) // trial)][:trial])
                part = [r for r in rows if r["threat_id"] in chosen]
                n = insert(conn, part)
                back = conn.execute(f"SELECT COUNT(*) FROM affected_ranges WHERE threat_id IN "
                                    f"({', '.join('?' for _ in chosen)})", tuple(chosen)).fetchone()[0]
                report["trial"] = {"threats": sorted(chosen), "ranges": len(part), "inserted": n, "read_back": back,
                                   "by_source": dict(Counter(r["source"] for r in part)),
                                   "second_pass_inserted": insert(conn, part)}
            report["inserted"] = insert(conn, rows)
            report["second_pass_inserted"] = insert(conn, rows)
            report["integrity_check"] = conn.execute("PRAGMA quick_check").fetchone()[0]
        finally:
            conn.close()
    os.makedirs(log_dir, exist_ok=True)
    path = os.path.join(log_dir, f"affected_ranges_{'apply' if apply else 'dryrun'}_{stamp}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1, ensure_ascii=False)
    report["log"] = path
    return report


def main() -> int:
    p = argparse.ArgumentParser(description="Load affected version ranges (dry run by default)")
    p.add_argument("--db", default=DEFAULT_DB)
    p.add_argument("--apply", action="store_true")
    p.add_argument("--no-fetch", action="store_true", help="compute from the cache only")
    p.add_argument("--sample", type=int, help="only the first N OSV records and N CVEs")
    p.add_argument("--trial", type=int, default=20, help="threats of the small trial before the full pass (--apply)")
    p.add_argument("--fetch-only", nargs="+", choices=("osv", "nvd", "cna"), metavar="SOURCE",
                   help="fetch only these sources this time (osv, nvd, cna); the others come from the cache")
    a = p.parse_args()
    try:
        from dotenv import load_dotenv
        load_dotenv(os.path.join(ROOT, "config", ".env.local"), override=False)
    except ImportError:
        pass
    r = run(a.db, apply=a.apply, do_fetch=not a.no_fetch, sample=a.sample,
            kinds=tuple(a.fetch_only or ("osv", "nvd", "cna")), trial=a.trial)
    cov = r["coverage"]
    for name in ("all_real_vulnerabilities", "default_view"):
        c = cov[name]
        print(f"{name}: {c['covered']}/{c['rows']} covered ({c['percent']} %), "
              f"only unstructured {c['only_unstructured']}")
        for s, v in c["by_source"].items():
            print(f"   {s:<10} {v['covered']:>5}/{v['rows']:<5} ({v['percent']} %)")
    print(f"ranges: {cov['ranges']}")
    print(f"advisory statuses found: {r['advisory_status_found']}")
    if a.apply:
        t = r.get("trial") or {}
        print(f"TRIAL: {len(t.get('threats', []))} threats, {t.get('ranges')} ranges, inserted {t.get('inserted')}, "
              f"read back {t.get('read_back')}, second pass {t.get('second_pass_inserted')}")
        print(f"inserted {r['inserted']}, second pass {r['second_pass_inserted']}, "
              f"integrity {r['integrity_check']}, backup {r['backup']}")
    print(f"log: {r['log']}")
    return 0


if __name__ == "__main__":
    sys.exit(locked_main(main, "reload_affected_ranges", only_with="--apply"))
