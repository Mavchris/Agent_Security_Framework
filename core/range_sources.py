"""
Affected version ranges of NEW rows, at collection time and in catch-ups
(fix of 2026-12-28: until then only the one-time load of December filled
affected_ranges, so a vulnerability collected after it had no range and
the component analysis could not see it).

Where the ranges of a row come from (core.affected_ranges does the parsing):
  - an OSV row (source GHSA or OSV): its OSV record - the one the scraper
    just received, else the cache, else /v1/vulns/<id>;
  - any other real vulnerability row with one CVE id (NVD, CVE, EUVD,
    CERT-FR...): the NVD record of that CVE (the one the NVD scraper just
    received, else the cache, else one NVD call by cveId, through the NVD
    scraper: NVD_API_KEY and its request spacing and retries) and the CNA
    record (CVE Services; the CVE scraper's own record when it has one).

Cache: data/range_cache/{osv,nvd,cna}.jsonl, the cache of the December
load - one line per record, append only. A record found there is used
without a call; a retry of a pending row asks the network again (a source
can publish its ranges later).

State of each checked row, table range_checks (one row per threat_id):
  loaded     ranges stored for the row, or already present in its
             duplicate group (same canonical_id);
  pending    a lookup failed (network error, call budget, offline) or the
             sources answered with no range: the next collection tries
             again; never dropped silently, counted in the collection
             journal;
  no_source  no identifier a range source knows (no OSV id, not exactly
             one CVE id): nothing to ask; counted too.

Ranges are only ever added (INSERT OR IGNORE by threat_id, source,
range_key): nothing here updates or deletes a stored range.
"""

import json
import os
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Callable, List, Optional, Tuple

from core import affected_ranges as AR
from core.enrichment import cve_of

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CNA_URL = "https://cveawg.mitre.org/api/cve/{}"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{}"
OSV_SOURCES = ("GHSA", "OSV")
STATUSES = ("loaded", "pending", "no_source")
FAILED = ("error", "budget", "offline")
GROUP_REASON = "ranges already in its duplicate group"

SCHEMA = """
CREATE TABLE IF NOT EXISTS range_checks (
    threat_id TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('loaded', 'pending', 'no_source')),
    reason TEXT,
    ranges INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 1,
    first_checked_at TEXT NOT NULL,
    checked_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_range_checks_status ON range_checks (status, checked_at);
"""


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------ cache

class Cache:
    """Append-only JSONL per source: {"id": ..., "record": ... | "missing": true}.
    The file is only opened for writing when a record is added."""

    def __init__(self, directory, kind):
        self.directory = directory
        self.path = os.path.join(directory, f"{kind}.jsonl")
        self.data = {}
        self._f = None
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        e = json.loads(line)
                        self.data[e["id"]] = e

    def put(self, ident, record=None, missing=False):
        e = {"id": ident, "fetched_at": _now()}
        if missing:
            e["missing"] = True
        else:
            e["record"] = record
        self.data[ident] = e
        if self._f is None:
            os.makedirs(self.directory, exist_ok=True)
            self._f = open(self.path, "a", encoding="utf-8")
        self._f.write(json.dumps(e, ensure_ascii=False) + "\n")
        self._f.flush()

    def close(self):
        if self._f is not None:
            self._f.close()
            self._f = None


def trim_nvd(cve):
    # metrics and weaknesses too: the same records serve the advisory updates
    return {k: cve.get(k) for k in ("id", "vulnStatus", "published", "lastModified", "configurations",
                                    "metrics", "weaknesses")}


def trim_cna(rec):
    meta = rec.get("cveMetadata") or {}
    cna = ((rec.get("containers") or {}).get("cna")) or {}
    kept = {"affected": cna.get("affected") or []}
    if (meta.get("state") or "").upper() == "REJECTED":
        # the reason may name the CVE to use instead (core.advisory_updates.designated_cve)
        kept.update(rejectedReasons=cna.get("rejectedReasons") or [], replacedBy=cna.get("replacedBy") or [])
    return {"cveMetadata": {k: meta.get(k) for k in ("cveId", "state", "dateUpdated")},
            "containers": {"cna": kept}}


def trim_osv(rec):
    return {k: rec.get(k) for k in ("id", "modified", "withdrawn", "affected") if rec.get(k) is not None}


# ------------------------------------------------------------ sources

class RangeSources:
    """Source records for ranges: cache first, then the network, within a call budget."""

    def __init__(self, cache_dir, nvd_fetch: Optional[Callable] = None, get: Optional[Callable] = None,
                 max_calls=300, pause=0.3, sleep=time.sleep, offline: Optional[bool] = None):
        # ASIF_OFFLINE (set by the test suite): no live call unless fakes are given
        self.offline = (bool(os.environ.get("ASIF_OFFLINE")) and nvd_fetch is None and get is None
                        if offline is None else offline)
        self._nvd_fetch, self._get = nvd_fetch, get
        self.sleep, self.pause = sleep, pause
        self.max_calls, self.calls = max_calls, 0
        self.caches = {k: Cache(cache_dir, k) for k in ("osv", "nvd", "cna")}
        self.lookups = Counter()          # "nvd cache", "cna live", "osv error"...

    def close(self):
        for c in self.caches.values():
            c.close()

    # the network, only through these two
    def _nvd(self, cve):
        if self._nvd_fetch is None:
            from scrapers.nvd_scraper import NVDScraper
            self._nvd_fetch = NVDScraper().fetch_cve      # NVD_API_KEY, spacing, retries
        rec = self._nvd_fetch(cve)
        return trim_nvd(rec) if rec else None

    def _http(self, url):
        if self._get is None:
            import requests
            self._get = requests.get
        try:
            r = self._get(url, timeout=30)
            if getattr(r, "status_code", 200) == 404:
                return None
            r.raise_for_status()
            return r.json()
        finally:
            self.sleep(self.pause)

    def record(self, kind, ident, fresh=False) -> Tuple[str, Optional[dict]]:
        """-> (status, record): ok, missing (the source does not know it), error, budget, offline."""
        cache = self.caches[kind]
        e = cache.data.get(ident)
        if e and not fresh and e.get("record") is not None:
            self.lookups[f"{kind} cache"] += 1
            return "ok", e["record"]
        if self.offline:
            self.lookups[f"{kind} offline"] += 1
            return "offline", None
        if self.calls >= self.max_calls:
            self.lookups[f"{kind} budget"] += 1
            return "budget", None
        self.calls += 1
        try:
            if kind == "nvd":
                rec = self._nvd(ident)
            elif kind == "cna":
                raw = self._http(CNA_URL.format(ident))
                rec = trim_cna(raw) if raw else None
            else:
                raw = self._http(OSV_VULN_URL.format(ident))
                rec = trim_osv(raw) if raw else None
        except Exception:  # noqa: BLE001 - this id only, tried again later
            self.lookups[f"{kind} error"] += 1
            return "error", None
        self.lookups[f"{kind} live"] += 1
        if rec is None:
            cache.put(ident, missing=True)
            return "missing", None
        cache.put(ident, rec)
        return "ok", rec

    def remember(self, kind, ident, rec):
        """A record a scraper just received: kept in the cache for later rows of the same CVE."""
        if rec and (self.caches[kind].data.get(ident) or {}).get("record") != rec:
            self.caches[kind].put(ident, rec)

    # ------------------------------------------------------------ one row

    def ranges_for(self, row: dict, threat: Optional[dict] = None, fresh=False) -> Tuple[List[dict], str, str]:
        """-> (ranges to store for row['threat_id'], status, reason). threat: the scraper's record of
        the row, if it was just collected (osv_record, nvd_record, cna_record)."""
        threat = threat or {}
        tid = row["threat_id"]
        out, failed, asked = [], [], []
        if row.get("source") in OSV_SOURCES:
            rec = threat.get("osv_record")
            if rec:
                self.remember("osv", tid, rec)
                st = "ok"
            else:
                st, rec = self.record("osv", tid, fresh)
            asked.append(f"osv {st}")
            if st in FAILED:
                failed.append(f"osv {st}")
            elif rec:
                out += AR.from_osv(rec)
        else:
            cve = cve_of(row)
            if not cve:
                return [], "no_source", "no OSV id and not exactly one CVE id"
            for kind, key, parse in (("nvd", "nvd_record", AR.from_nvd), ("cna", "cna_record", AR.from_cna)):
                rec = threat.get(key)
                if rec:
                    self.remember(kind, cve, rec)
                    st = "ok"
                else:
                    st, rec = self.record(kind, cve, fresh)
                asked.append(f"{kind} {st}")
                if st in FAILED:
                    failed.append(f"{kind} {st}")
                elif rec:
                    out += parse(rec)
        seen, rows = set(), []
        for r in out:
            if r["range_key"] not in seen:
                seen.add(r["range_key"])
                rows.append({**r, "threat_id": tid})
        if failed:
            return rows, "pending", "lookup failed: " + ", ".join(failed)
        if not rows:
            return rows, "pending", "no range published by the source (" + ", ".join(asked) + ")"
        return rows, "loaded", ", ".join(asked)


# ------------------------------------------------------------ database

def ensure_tables(conn):
    conn.executescript(AR.SCHEMA)
    conn.executescript(SCHEMA)


def group_has_ranges(conn, row) -> bool:
    """Ranges already stored for the row or for another row of its duplicate group."""
    if row.get("canonical_id"):
        return conn.execute("SELECT 1 FROM affected_ranges r JOIN threats t ON t.threat_id = r.threat_id "
                            "WHERE t.canonical_id = ? LIMIT 1", (row["canonical_id"],)).fetchone() is not None
    return conn.execute("SELECT 1 FROM affected_ranges WHERE threat_id = ? LIMIT 1",
                        (row["threat_id"],)).fetchone() is not None


def insert_ranges(conn, rows, collected_at) -> int:
    """INSERT OR IGNORE; -> ranges actually added."""
    before = conn.total_changes
    conn.executemany(f"INSERT OR IGNORE INTO affected_ranges ({', '.join(AR.COLUMNS)}) "
                     f"VALUES ({', '.join('?' for _ in AR.COLUMNS)})",
                     [tuple({**r, "collected_at": collected_at}.get(c) for c in AR.COLUMNS) for r in rows])
    return conn.total_changes - before


def record_check(conn, threat_id, status, reason, ranges, at):
    conn.execute("INSERT INTO range_checks (threat_id, status, reason, ranges, attempts, first_checked_at, "
                 "checked_at) VALUES (?, ?, ?, ?, 1, ?, ?) ON CONFLICT(threat_id) DO UPDATE SET "
                 "status = excluded.status, reason = excluded.reason, ranges = range_checks.ranges + excluded.ranges, "
                 "attempts = range_checks.attempts + 1, checked_at = excluded.checked_at",
                 (threat_id, status, reason, ranges, at, at))


def check_row(conn, sources: RangeSources, row: dict, threat: Optional[dict] = None, fresh=False) -> dict:
    """Ranges of one real vulnerability row, stored with its state (caller commits). -> entry."""
    at = _now()
    own = bool(threat) and any(threat.get(k) for k in ("osv_record", "nvd_record", "cna_record"))
    if not fresh and not own and group_has_ranges(conn, row):
        # a new duplicate (an EUVD row of a CVE whose NVD row has ranges): nothing to ask
        status, reason, added = "loaded", GROUP_REASON, 0
    else:
        # a failed lookup leaves the row pending even when the other source gave ranges: the
        # retry asks both again, and INSERT OR IGNORE keeps what was stored
        rows, status, reason = sources.ranges_for(row, threat, fresh=fresh)
        added = insert_ranges(conn, rows, at)
    record_check(conn, row["threat_id"], status, reason, added, at)
    return {"threat_id": row["threat_id"], "status": status, "reason": reason, "ranges": added}


def is_real_vulnerability(row) -> bool:
    return not row.get("is_synthetic") and row.get("item_type") == "vulnerability"


def summary(entries) -> dict:
    c = Counter(e["status"] for e in entries)
    return {"rows": len(entries), **{s: c.get(s, 0) for s in STATUSES},
            "ranges": sum(e["ranges"] for e in entries)}


def pending_rows(conn, exclude=(), limit=None) -> List[dict]:
    """Rows waiting for their ranges, oldest check first."""
    import sqlite3
    previous = conn.row_factory
    conn.row_factory = sqlite3.Row
    try:
        rows = [dict(r) for r in conn.execute(
            "SELECT t.* FROM range_checks c JOIN threats t ON t.threat_id = c.threat_id "
            "WHERE c.status = 'pending' ORDER BY c.checked_at, c.threat_id")]
    finally:
        conn.row_factory = previous
    rows = [r for r in rows if r["threat_id"] not in set(exclude)]
    return rows[:limit] if limit else rows


def count_pending(conn) -> int:
    return conn.execute("SELECT COUNT(*) FROM range_checks WHERE status = 'pending'").fetchone()[0]
