"""
Affected version ranges of a vulnerability (Vague E, step 1).

One row of `affected_ranges` per interval and per package or product, tied
to a threat row by threat_id, with the source that published it:

  osv  - an OSV record (GHSA, PYSEC, GO...): affected[].ranges (ECOSYSTEM,
         SEMVER, GIT events) and affected[].versions;
  nvd  - the NVD record of a CVE: vulnerable cpeMatch entries, with their
         versionStart*/versionEnd* bounds or the exact version of the CPE;
  cna  - the CNA record of a CVE (CVE Services, CVE JSON 5): affected[].
         versions. Only structured entries become ranges; free text
         ("before 2.3", "all versions") is kept raw as range_type 'text',
         which can only ever give "a verifier".

Fields of an interval (OSV semantics): `introduced` is the first affected
version ("0": from the first version), inclusive unless
introduced_inclusive = 0 (NVD versionStartExcluding); `fixed` is the first
version that is NOT affected (exclusive); `last_affected` is the last
version that IS affected (inclusive). An interval with neither fixed nor
last_affected has no known end. exact_versions: JSON list of versions
listed as affected one by one. raw: the source fragment the row comes from.

Nothing here touches the network or the database: these are pure functions
over records already fetched; scripts/maintenance/reload_affected_ranges_2026_12.py
fetches, and writes only with --apply.

Duplicates: a range stays on the row of the source that published it. A
row inherits the ranges of the rows linked to it (same canonical_id) when
it is evaluated, with the source of each range kept (step 4), never by
copying rows here.
"""

import hashlib
import json
import re
from typing import Iterable, List, Optional

SOURCES = ("osv", "nvd", "cna")
RANGE_TYPES = ("ecosystem", "semver", "cpe", "git", "text")

SCHEMA = """
CREATE TABLE IF NOT EXISTS affected_ranges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_id TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('osv', 'nvd', 'cna')),
    package_type TEXT,
    ecosystem TEXT,
    package_name TEXT,
    cpe_vendor TEXT,
    cpe_product TEXT,
    range_type TEXT NOT NULL CHECK (range_type IN ('ecosystem', 'semver', 'cpe', 'git', 'text')),
    introduced TEXT,
    introduced_inclusive INTEGER,
    fixed TEXT,
    last_affected TEXT,
    exact_versions TEXT,
    raw TEXT,
    source_modified_at TEXT,
    collected_at TEXT NOT NULL,
    range_key TEXT NOT NULL,
    UNIQUE (threat_id, source, range_key)
);
CREATE INDEX IF NOT EXISTS idx_ranges_package ON affected_ranges (ecosystem, package_name);
CREATE INDEX IF NOT EXISTS idx_ranges_cpe ON affected_ranges (cpe_vendor, cpe_product);
CREATE INDEX IF NOT EXISTS idx_ranges_threat ON affected_ranges (threat_id);
"""

KEY_FIELDS = ("package_type", "ecosystem", "package_name", "cpe_vendor", "cpe_product", "range_type",
              "introduced", "introduced_inclusive", "fixed", "last_affected", "exact_versions")
COLUMNS = ("threat_id", "source") + KEY_FIELDS + ("raw", "source_modified_at", "collected_at", "range_key")


def range_key(r: dict) -> str:
    """Identity of a range within (threat_id, source), for idempotent
    reloads: every field that defines it and the source fragment (two
    free-text entries have no bound to tell them apart), not when it was
    collected or modified."""
    ident = json.dumps([r.get(k) for k in KEY_FIELDS] + [r.get("raw")], ensure_ascii=False)
    return hashlib.sha256(ident.encode("utf-8")).hexdigest()[:32]


def _row(**kw) -> dict:
    r = {k: None for k in KEY_FIELDS}
    r.update(kw)
    if isinstance(r.get("exact_versions"), list):
        r["exact_versions"] = json.dumps(r["exact_versions"], ensure_ascii=False) if r["exact_versions"] else None
    if isinstance(r.get("raw"), (dict, list)):
        r["raw"] = json.dumps(r["raw"], ensure_ascii=False, sort_keys=True)
    r["range_key"] = range_key(r)
    return r


# ---------------------------------------------------------------- OSV

def from_osv(record: dict) -> List[dict]:
    """Ranges of one OSV record (https://ossf.github.io/osv-schema/)."""
    out = []
    modified = record.get("modified")
    for aff in record.get("affected") or []:
        pkg = aff.get("package") or {}
        base = dict(source="osv", package_type="package", ecosystem=pkg.get("ecosystem"),
                    package_name=pkg.get("name"), source_modified_at=modified)
        for rng in aff.get("ranges") or []:
            rtype = {"ECOSYSTEM": "ecosystem", "SEMVER": "semver", "GIT": "git"}.get(rng.get("type"), "text")
            for interval in _osv_intervals(rng.get("events") or []):
                out.append(_row(**base, range_type=rtype, introduced_inclusive=1,
                                raw={"type": rng.get("type"), "events": rng.get("events"),
                                     **({"repo": rng["repo"]} if rng.get("repo") else {})},
                                **interval))
        versions = [v for v in aff.get("versions") or [] if v]
        if versions:
            out.append(_row(**base, range_type="ecosystem", exact_versions=sorted(set(versions)),
                            raw={"versions": "listed one by one by the source"}))
    return out


def _osv_intervals(events: Iterable[dict]) -> List[dict]:
    """OSV events, in order, to intervals. 'limit' only bounds a GIT
    range's commit walk: it is not a fix and is ignored here."""
    intervals, cur = [], None
    for ev in events:
        if "introduced" in ev:
            if cur is not None:  # a new start before an end: the previous one stays open
                intervals.append(cur)
            cur = {"introduced": str(ev["introduced"]), "fixed": None, "last_affected": None}
        elif "fixed" in ev or "last_affected" in ev:
            if cur is None:  # an end with no start: from the first version
                cur = {"introduced": "0", "fixed": None, "last_affected": None}
            if "fixed" in ev:
                cur["fixed"] = str(ev["fixed"])
            else:
                cur["last_affected"] = str(ev["last_affected"])
            intervals.append(cur)
            cur = None
    if cur is not None:
        intervals.append(cur)
    return intervals


# ---------------------------------------------------------------- NVD

def parse_cpe(criteria: str) -> Optional[dict]:
    """cpe:2.3:part:vendor:product:version:update:... -> dict, or None."""
    parts = re.split(r"(?<!\\):", criteria or "")
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    unesc = [p.replace("\\", "") for p in parts]
    return {"part": unesc[2], "vendor": unesc[3], "product": unesc[4], "version": unesc[5],
            "update": unesc[6] if len(unesc) > 6 else "*"}


def from_nvd(cve: dict) -> List[dict]:
    """Ranges of one NVD CVE record (the 'cve' object of API 2.0)."""
    out = []
    modified = cve.get("lastModified")
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue  # platform the product runs on, not the product
                cpe = parse_cpe(m.get("criteria"))
                if cpe is None:
                    continue
                base = dict(source="nvd", package_type="cpe", cpe_vendor=cpe["vendor"],
                            cpe_product=cpe["product"], range_type="cpe", source_modified_at=modified,
                            raw={k: m[k] for k in sorted(m) if k in (
                                "criteria", "versionStartIncluding", "versionStartExcluding",
                                "versionEndIncluding", "versionEndExcluding", "matchCriteriaId")})
                start_in, start_ex = m.get("versionStartIncluding"), m.get("versionStartExcluding")
                end_ex, end_in = m.get("versionEndExcluding"), m.get("versionEndIncluding")
                if any((start_in, start_ex, end_ex, end_in)):
                    out.append(_row(**base, introduced=start_in or start_ex or "0",
                                    introduced_inclusive=0 if start_ex else 1,
                                    fixed=end_ex, last_affected=end_in))
                elif cpe["version"] not in ("*", "-", ""):
                    version = cpe["version"] if cpe["update"] in ("*", "-", "") \
                        else f"{cpe['version']} {cpe['update']}"
                    out.append(_row(**base, exact_versions=[version]))
                else:
                    # every version, or none given: no bound at all
                    out.append(_row(**base, introduced="0", introduced_inclusive=1))
    return out


# ---------------------------------------------------------------- CNA

_TEXT = re.compile(r"\s|[<>=,;*]|\b(before|prior|through|and|or|all|earlier|later|up to|versions?)\b|^x$", re.I)


def _is_text(v) -> bool:
    return v is not None and bool(_TEXT.search(str(v).strip()))


def from_cna(record: dict) -> List[dict]:
    """Ranges of one CVE JSON 5 record (containers.cna.affected)."""
    out = []
    cna = ((record.get("containers") or {}).get("cna")) or {}
    modified = (record.get("cveMetadata") or {}).get("dateUpdated")
    for aff in cna.get("affected") or []:
        base = dict(source="cna", package_type="package" if aff.get("packageName") else "product",
                    ecosystem=_ecosystem_of(aff.get("collectionURL")),
                    package_name=aff.get("packageName") or aff.get("product"),
                    cpe_vendor=aff.get("vendor"), cpe_product=aff.get("product"), source_modified_at=modified)
        for v in aff.get("versions") or []:
            if v.get("status") != "affected":
                continue  # 'unaffected' / 'unknown' entries are not affected ranges
            version, lt, lte = v.get("version"), v.get("lessThan"), v.get("lessThanOrEqual")
            vtype = (v.get("versionType") or "").lower()
            raw = {k: v[k] for k in sorted(v)}
            if any(_is_text(x) for x in (version, lt, lte)) or version in (None, "", "n/a", "unspecified"):
                out.append(_row(**base, range_type="text", raw=raw))
            elif lt or lte:
                rtype = "git" if vtype == "git" else ("semver" if vtype == "semver" else "ecosystem")
                out.append(_row(**base, range_type=rtype, introduced=str(version), introduced_inclusive=1,
                                fixed=lt, last_affected=lte, raw=raw))
            else:
                rtype = "git" if vtype == "git" else ("semver" if vtype == "semver" else "ecosystem")
                out.append(_row(**base, range_type=rtype, exact_versions=[str(version)], raw=raw))
    return out


_COLLECTIONS = {"pypi.org": "PyPI", "npmjs.com": "npm", "registry.npmjs.org": "npm", "pkg.go.dev": "Go",
                "github.com": None, "crates.io": "crates.io", "repo.maven.apache.org": "Maven",
                "rubygems.org": "RubyGems", "packagist.org": "Packagist", "nuget.org": "NuGet"}


def _ecosystem_of(url) -> Optional[str]:
    if not url:
        return None
    host = re.sub(r"^https?://(www\.)?", "", str(url)).split("/")[0].lower()
    return _COLLECTIONS.get(host)


# ---------------------------------------------------------------- usable

def is_structured(r: dict) -> bool:
    """A range that a version comparator can use: not free text, not a GIT
    commit range, and with a bound or a listed version. An OSV interval
    from "0" with no end says every version is affected (no fix yet); an
    NVD CPE with no bound at all ('*') says nothing reliable about versions."""
    if r.get("range_type") in ("text", "git"):
        return False
    if r.get("exact_versions"):
        return True
    if r.get("fixed") or r.get("last_affected"):
        return True
    if r.get("introduced") in (None, ""):
        return False
    return not (r.get("source") == "nvd" and r.get("introduced") == "0")
