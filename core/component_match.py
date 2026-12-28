"""
Component analysis, matching and comparison (Vague E, step 4).

For each component of an agent's inventory (core.inventory), the stored
ranges (affected_ranges, step 1) that name the same software are found,
grouped by vulnerability (a duplicate group: same canonical_id, so an NVD
row inherits the ranges of its GHSA / OSV / EUVD twins, each range keeping
its source), and the installed version is compared with them.

Identity, in this order (core.inventory normalizes the names):
  1. purl     - the component's purl (without version) equals the purl of
                the range's ecosystem and package;
  2. name     - same ecosystem and same normalized package name;
  3. cpe      - the CPE vendor and product (NVD) or the CNA vendor and
                product of the range are those of the component: given by
                the component itself (an SBOM's cpe, the Ollama server) or by
                the verified table config/component_identity.json (proof
                per entry). product_aliases.json is for display only.
A component with no ecosystem, no purl and no cpe is never matched by its
name alone: ranges that carry that name give "a verifier" (identity
ambiguous).

Verdicts, per component and vulnerability:
  affected      - three proofs: an exact version, an identified product, a
                  stored structured range that contains the version;
  not_affected  - an exact, readable version that at least one source
                  leaves out of a bounded interval, that no source puts in,
                  and with no source giving only text or an unbounded "every
                  version" for it (a doubt gives "a verifier"). A version
                  merely absent from a list of affected versions - NVD often
                  names only the version that was reported - says nothing
                  about it (listed_versions_only);
  to_verify     - everything else, with the reason: version_not_exact,
                  version_unreadable, no_comparator, unstructured_range
                  (free text, git commits, an NVD CPE with no bound),
                  sources_disagree (one source's range contains the version,
                  another's does not), identity_ambiguous, identity_repository
                  (a source names a repository of several packages, not
                  this one, and does not agree with the other sources).
An advisory rejected or withdrawn at its source (advisory_status) never
gives "affected": its ranges are left out, and counted.

CNA entries kept as text are read when their bounds need no guess
(parse_cna_text: ">= 1.87.0, < 1.100.4", "< 1.88.6", "unspecified" with
lessThan, a start with lessThanOrEqual "*"); "every version up to latest"
stays text. In a vulnerability already tied to the component, the NVD or
CNA ranges of the same CVE that name the component itself are evaluated
too (same_cve_name), so that a disagreeing source is not missed.

Comparators (core.versions): PEP 440 for PyPI, Semantic Versioning for npm,
Go and crates.io; the ranges of an NVD CPE or of a CNA record with no
ecosystem use the component's ecosystem comparator when it has one,
otherwise the dotted-numeric CPE comparator. Each verdict carries its
proof: the installed version, every range considered with its source and
the threat row it comes from, the fixed versions, the reason.

Read only: the database is opened by the caller, nothing is written, no
network call.
"""

import json
import os
import re
from collections import defaultdict
from typing import Dict, List, Optional

from core import versions as V
from core.affected_ranges import is_structured
from core.inventory import normalize_name, purl_of

IDENTITY_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config",
                             "component_identity.json")
WITHDRAWN = ("rejected", "withdrawn")
# CNA entries that list "0" or "*" as the affected version mean "every version", not a version.
_NOT_A_VERSION = {"0", "*", "-", "n/a", "unspecified", "all", "x"}

REASONS = {
    "version_not_exact": "the installed version is not exact (a range or no version)",
    "version_unreadable": "the version cannot be read by the comparator of this ecosystem",
    "no_comparator": "no version comparator for this ecosystem yet",
    "unstructured_range": "the source gives no usable range (free text, git commits, every version without a bound)",
    "sources_disagree": "the sources disagree for this version",
    "identity_ambiguous": "the component has no ecosystem, purl or CPE: the name alone does not identify it",
    "identity_repository": "a source names a repository holding several packages, not this precise package, "
                           "and does not agree with the sources that name it",
    "listed_versions_only": "the source lists affected versions one by one and this version is not listed: "
                            "that does not say it is safe",
    "no_fix_published": "no source publishes a fixed version: a range that only ends at a last affected version "
                        "does not prove a later version is fixed",
    "no_version_range": "no known version range: the vulnerability names this product, but no source publishes "
                        "the affected versions",
}
# How a vulnerability with no range is tied to a component (maintainer decision 2026-12-28): only by a
# verified identity, never by the name alone, a product alias or a description.
LINKS = ("package", "cpe", "cna")


# ------------------------------------------------------------ identity table

def load_identity(path: str = IDENTITY_FILE) -> dict:
    """{(ecosystem, name): {"cpe": {(vendor, product)}, "cna": {(vendor, product)}}} and the reverse
    {("cpe", vendor, product): {(ecosystem, name)}}."""
    if not os.path.exists(path):
        return {"by_package": {}, "by_name": {}, "repositories": set()}
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    by_package, by_name = {}, defaultdict(set)
    # names of a repository of several packages (maintainer rule 2026-12-24): they identify a package
    # only when they name it precisely; otherwise their ranges give "a verifier"
    repositories = {(x["kind"], x["vendor"].lower(), x["product"].lower()) for x in doc.get("repositories") or []}
    for e in doc.get("entries") or []:
        key = (e["ecosystem"], normalize_name(e["ecosystem"], e["name"]))
        d = by_package.setdefault(key, {"cpe": set(), "cna": set()})
        for kind in ("cpe", "cna"):
            for x in e.get(kind) or []:
                vp = (x["vendor"].lower(), x["product"].lower())
                d[kind].add(vp)
                by_name[(kind,) + vp].add(key)
    return {"by_package": by_package, "by_name": dict(by_name), "repositories": repositories}


def names_package(product: Optional[str], name: str, vendor: Optional[str] = None) -> bool:
    """The product, its last path part, or "vendor/product" (an npm scope written as the vendor) is the
    package name itself (CPE underscores read as dashes)."""
    if not product:
        return False
    forms = [product.split("/")[-1]] + ([f"{vendor}/{product}"] if vendor else [])
    return any(normalize_name("PyPI", f.replace("_", "-")) == normalize_name("PyPI", name) for f in forms)


def _cpe_vp(cpe: Optional[str]):
    parts = (cpe or "").split(":")
    if len(parts) >= 5 and parts[0] == "cpe" and parts[1] == "2.3":
        return parts[3].lower(), parts[4].lower()
    return None


def _purl_base(purl: Optional[str]) -> Optional[str]:
    if not purl:
        return None
    return purl.split("?")[0].split("#")[0].rsplit("@", 1)[0] if "@" in purl.split("/")[-1] else purl.split("?")[0]


# ------------------------------------------------------------ loading

def load_ranges(conn) -> List[dict]:
    """Every stored range with what its threat row says (group, status, KEV, severity)."""
    cols = ("id", "threat_id", "source", "package_type", "ecosystem", "package_name", "cpe_vendor", "cpe_product",
            "range_type", "introduced", "introduced_inclusive", "fixed", "last_affected", "exact_versions", "raw")
    tcols = ("group_id", "advisory_status", "is_synthetic", "item_type")
    sql = (f"SELECT {', '.join('r.' + c for c in cols)}, COALESCE(t.canonical_id, t.threat_id), "
           "t.advisory_status, COALESCE(t.is_synthetic, 0), t.item_type "
           "FROM affected_ranges r JOIN threats t ON t.threat_id = r.threat_id")
    out = []
    for row in conn.execute(sql):
        r = dict(zip(cols + tcols, row))
        if r["exact_versions"]:
            try:
                r["exact_versions"] = json.loads(r["exact_versions"])
            except ValueError:
                r["exact_versions"] = None
        out.append(r)
    return out


class Index:
    """The ranges, indexed by package and by vendor / product."""

    def __init__(self, ranges: List[dict]):
        self.by_package = defaultdict(list)
        self.by_name_only = defaultdict(list)
        self.by_vp = defaultdict(list)
        self.by_group = defaultdict(list)
        for r in ranges:
            if r["is_synthetic"]:
                continue
            self.by_group[r["group_id"]].append(r)
            if r["ecosystem"] and r["package_name"]:
                self.by_package[(r["ecosystem"], normalize_name(r["ecosystem"], r["package_name"]))].append(r)
            if r["package_name"]:
                self.by_name_only[normalize_name("PyPI", r["package_name"])].append(r)
            if r["cpe_vendor"] and r["cpe_product"] and not r["ecosystem"]:
                kind = "cpe" if r["source"] == "nvd" else "cna"
                self.by_vp[(kind, r["cpe_vendor"].strip().lower(), r["cpe_product"].strip().lower())].append(r)


def groups_info(conn, group_ids) -> Dict[str, dict]:
    """Per vulnerability group: its reference row (the one the default view shows), its members, KEV, severity."""
    from core.views import default_view
    ids = sorted(set(group_ids))
    out = {}
    view_where = default_view().where
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        marks = ", ".join("?" for _ in chunk)
        for row in conn.execute(
                f"SELECT COALESCE(canonical_id, threat_id), threat_id, duplicate_of, kev_date_added, severity, "
                f"severity_source, cvss_score, advisory_status, ({view_where}) FROM threats "
                f"WHERE COALESCE(canonical_id, threat_id) IN ({marks}) AND COALESCE(is_synthetic, 0) = 0", chunk):
            gid, tid, dup, kev, sev, sev_src, score, status, in_view = row
            g = out.setdefault(gid, {"members": [], "reference": None, "kev": None, "in_default_view": False})
            g["members"].append(tid)
            if dup is None and (g["reference"] is None or in_view):
                g.update(reference=tid, severity=sev, severity_source=sev_src, cvss_score=score)
            g["kev"] = g["kev"] or kev
            g["in_default_view"] = g["in_default_view"] or bool(in_view)
    return out


# ------------------------------------------------------------ comparison

_BLANK = {"", "unspecified", "0", "n/a", "*", "all", "-"}
_EVERY = {"latest", "*"}
_CLAUSE = re.compile(r"^(>=|<=|>|<|=)?\s*v?([0-9][^\s,]*)$")


def parse_cna_text(raw) -> Optional[dict]:
    """The bounds of a CNA version entry kept as text, when they can be read
    without guessing: "version": ">= 1.87.0, < 1.100.4" / "< 1.88.6" /
    "<= 1.4.3" (GitHub's CNA writes them so), or "version": "unspecified"
    with lessThan / lessThanOrEqual, or a start with lessThanOrEqual "*"
    (every later version). -> range fields, or None (stays free text).
    "unspecified" up to "latest" says every version: None."""
    try:
        e = json.loads(raw) if isinstance(raw, str) else dict(raw or {})
    except ValueError:
        return None
    version = str(e.get("version") or "").strip()
    lt, lte = e.get("lessThan"), e.get("lessThanOrEqual")
    blank = version.lower() in _BLANK
    if lt or lte:
        upper = str(lt or lte).strip()
        if upper.lower() in _EVERY:
            return None if blank else ({"introduced": version.lstrip("v"), "introduced_inclusive": 1}
                                       if _CLAUSE.match(version) else None)
        if not blank or not _CLAUSE.match(upper):
            return None
        return {"introduced": "0", "introduced_inclusive": 1, ("fixed" if lt else "last_affected"): upper.lstrip("v")}
    out = {}
    for clause in [c.strip() for c in version.split(",") if c.strip()]:
        m = _CLAUSE.match(clause)
        if not m:
            return None
        op, v = m.group(1) or "=", m.group(2)
        if op in (">=", ">"):
            out.update(introduced=v, introduced_inclusive=1 if op == ">=" else 0)
        elif op == "<":
            out["fixed"] = v
        elif op == "<=":
            out["last_affected"] = v
        else:
            out.setdefault("exact_versions", []).append(v)
    if not out:
        return None
    if ("fixed" in out or "last_affected" in out) and "introduced" not in out:
        out.update(introduced="0", introduced_inclusive=1)
    return out


def bounds_of(r: dict) -> Optional[dict]:
    """The comparable fields of a range, or None when it gives no usable
    bound (free text, git commits, every version without a bound)."""
    if r.get("range_type") == "git":
        return None
    if r.get("range_type") == "text":
        return parse_cna_text(r.get("raw")) if r.get("source") == "cna" else None
    if not is_structured(r):
        return None
    b = {k: r.get(k) for k in ("introduced", "introduced_inclusive", "fixed", "last_affected", "exact_versions")}
    ex = [x for x in (b.get("exact_versions") or []) if str(x).strip().lower() not in _NOT_A_VERSION]
    b["exact_versions"] = ex or None
    if not (ex or b.get("introduced") or b.get("fixed") or b.get("last_affected")):
        return None
    return b


def _kind_for(r: dict, component: dict) -> Optional[str]:
    if r["ecosystem"]:
        return V.comparator_for(r["ecosystem"])
    return V.comparator_for(component.get("ecosystem")) or "cpe"


_QUALIFIED = re.compile(r"^v?(\d+(?:\.\d+)*)[\s._+-]*([A-Za-z][A-Za-z0-9.\s_-]*)$")


def _same_qualified(kind: str, version: str, listed: str) -> bool:
    """A listed version written with a qualifier in another notation
    ("5.1.0 beta8" for 5.1.0-beta.8): the same numbers (compared by the
    comparator) and the same qualifier once separators are removed. Used
    only for equality with a listed version, never for an order."""
    a, b = _QUALIFIED.match(str(version).strip()), _QUALIFIED.match(str(listed).strip())
    if not (a and b):
        return False
    try:
        same_core = V.compare("cpe", a.group(1), b.group(1)) == 0
    except V.Unreadable:
        return False
    norm = lambda q: re.sub(r"[\s._-]", "", q).lower()  # noqa: E731
    return same_core and norm(a.group(2)) == norm(b.group(2))


def statement(kind: str, version: str, b: dict) -> str:
    """What a range says about a version: 'in', 'out' (before the
    introduction, or at or after a fixed version), 'after_last' (after the
    last affected version, the range giving no fixed version: that never
    proves "not affected", maintainer decision 2026-12-27) or 'unlisted' (a
    list of versions that does not name it: says nothing). An interval whose
    start is its end (one version) is a list. Raises versions.Unreadable
    when the version or a bound cannot be read."""
    if not V.readable(kind, version):
        raise V.Unreadable(version)
    listed = list(b.get("exact_versions") or [])
    lo, fixed, last = b.get("introduced"), b.get("fixed"), b.get("last_affected")
    if last and not fixed and lo not in (None, "", "0") and lo == last:
        listed, lo, last = listed + [lo], None, None
    for x in listed:
        try:
            if V.compare(kind, version, x) == 0:
                return "in"
        except V.Unreadable:
            if _same_qualified(kind, version, x):   # NVD "5.1.0 beta8" (CPE update field) = npm "5.1.0-beta.8"
                return "in"
    if not (lo or fixed or last):
        return "unlisted"
    if lo not in (None, "", "0"):
        c = V.compare(kind, version, lo)
        if c < 0 or (c == 0 and b.get("introduced_inclusive") == 0):
            return "out"
    if fixed:
        return "in" if V.compare(kind, version, fixed) < 0 else "out"
    if last:
        return "in" if V.compare(kind, version, last) <= 0 else "after_last"
    return "in"  # no known end: every version from the start is affected (no fix yet)


def _evidence(r, verdict, identity):
    return {"source": r["source"], "threat_id": r["threat_id"], "identity": identity, "range_type": r["range_type"],
            "ecosystem": r["ecosystem"], "package": r["package_name"],
            "cpe": f"{r['cpe_vendor']}:{r['cpe_product']}" if r["cpe_vendor"] else None,
            "introduced": r["introduced"], "introduced_inclusive": r["introduced_inclusive"], "fixed": r["fixed"],
            "last_affected": r["last_affected"], "exact_versions": r["exact_versions"],
            "contains_version": verdict}


def candidates(component: dict, index: Index, identity: dict):
    """-> (list of (range, identity kind), ambiguous: bool)."""
    eco = component.get("ecosystem")
    name = component.get("name") or ""
    found, seen = [], set()

    def add(r, how):
        if r["id"] not in seen:
            seen.add(r["id"])
            found.append((r, how))

    vps = set()
    own = _cpe_vp(component.get("cpe"))
    if own:
        vps.add(("cpe",) + own)
    if eco:
        key = (eco, normalize_name(eco, name))
        how = "purl" if _purl_base(component.get("purl")) == purl_of(eco, name, None) else "name"
        for r in index.by_package.get(key, []):
            add(r, how)
        ident = identity["by_package"].get(key) or {}
        vps |= {("cpe",) + vp for vp in ident.get("cpe", ())} | {("cna",) + vp for vp in ident.get("cna", ())}
    for vp in sorted(vps):
        for r in index.by_vp.get(vp, []):
            add(r, "cpe" if vp[0] == "cpe" else "cna_name")
        # the component's own CPE also names packages through the verified table (Ollama: Go module)
        for pkg in identity["by_name"].get(vp, ()):
            for r in index.by_package.get(pkg, []):
                add(r, "cpe_table")
    ambiguous = False
    if not eco and not own and not component.get("purl"):
        hits = index.by_name_only.get(normalize_name("PyPI", name), [])
        if hits:
            ambiguous = True
            for r in hits:
                add(r, "name_only")
    return found, ambiguous


def judge(component: dict, ranges: List[tuple], ambiguous: bool) -> dict:
    """Verdict for one component and one vulnerability group (ranges: (range, identity) of that group)."""
    version = component.get("version")
    exact = component.get("version_kind") == "exact" and bool(version)
    kept = [(r, how) for r, how in ranges if r["advisory_status"] not in WITHDRAWN]
    withdrawn = len(ranges) - len(kept)
    evidence, per_source = [], defaultdict(set)
    repository = set()        # what the ranges reached through a repository name say: never a proof
    fixed = set()
    for r, how in kept:
        if how == "repository":
            b = bounds_of(r)
            kind = _kind_for(r, component) if b else None
            said = "unstructured" if b is None else ("no_comparator" if kind is None else None)
            if said is None and exact:
                try:
                    said = statement(kind, version, b)
                except V.Unreadable:
                    said = "unreadable"
            evidence.append(_evidence(r, said == "in" if said in ("in", "out") else None, how))
            if said:
                repository.add(said)
            continue
        b = bounds_of(r)
        if b and b.get("fixed"):
            fixed.add(b["fixed"])
        if b is None:
            if r.get("range_type") != "git":   # git commit ranges repeat the version ranges of the same record
                per_source[r["source"]].add("unstructured")
            evidence.append(_evidence(r, None, how))
            continue
        kind = _kind_for(r, component)
        if kind is None:
            evidence.append(_evidence(r, None, how))
            per_source[r["source"]].add("no_comparator")
            continue
        if not exact:
            evidence.append(_evidence(r, None, how))
            continue
        try:
            said = statement(kind, version, b)
        except V.Unreadable:
            evidence.append(_evidence(r, None, how))
            per_source[r["source"]].add("unreadable")
            continue
        evidence.append(_evidence(r, said == "in" if said != "unlisted" else None, how))
        per_source[r["source"]].add(said)
    says_in = {s for s, v in per_source.items() if "in" in v}
    says_out = {s for s, v in per_source.items() if "out" in v and "in" not in v}
    # a source whose range ends at a last affected version below this one still disagrees with a source
    # that says "in", but it never proves "not affected" on its own
    says_past_last = {s for s, v in per_source.items() if "after_last" in v and "in" not in v}
    flags = set().union(*per_source.values()) if per_source else set()
    if not kept:
        verdict, reason = None, None              # only withdrawn advisories: nothing to say
    elif ambiguous:
        verdict, reason = "to_verify", "identity_ambiguous"
    elif not exact:
        verdict, reason = "to_verify", "version_not_exact"
    elif says_in and (says_out or says_past_last):
        verdict, reason = "to_verify", "sources_disagree"
    elif says_in:
        verdict, reason = "affected", None
    elif "unreadable" in flags:
        verdict, reason = "to_verify", "version_unreadable"
    elif "no_comparator" in flags:
        verdict, reason = "to_verify", "no_comparator"
    elif "after_last" in flags and not says_out:
        # "not affected" needs a fixed version in at least one source, or a version before the
        # introduction; a last affected version alone does not prove a later one is fixed
        verdict, reason = "to_verify", "no_fix_published"
    elif "unstructured" in flags:
        # a source gives no usable bound: "not affected" is not proven
        verdict, reason = "to_verify", "unstructured_range"
    elif says_out:
        verdict, reason = "not_affected", None
    else:
        verdict, reason = "to_verify", "listed_versions_only"
    # a repository name that does not agree: "a verifier" (agreeing, or only listing versions: no effect)
    if verdict == "affected" and "out" in repository:
        verdict, reason = "to_verify", "identity_repository"
    elif verdict == "not_affected" and repository & {"in", "unstructured", "unreadable", "no_comparator"}:
        verdict, reason = "to_verify", "identity_repository"
    return {"verdict": verdict, "reason": reason, "reason_text": REASONS.get(reason), "installed": version,
            "version_spec": component.get("version_spec"), "fixed_versions": sorted(fixed),
            "sources_in": sorted(says_in), "sources_out": sorted(says_out),
            "withdrawn_ranges_ignored": withdrawn, "evidence": evidence}


_PLACEHOLDER_NAMES = {"n/a", "na", "unknown", "*", "-", ""}


def _same_group_names(component: dict, index: Index, by_group, repositories=frozenset()) -> None:
    """In a vulnerability already tied to the component (purl, name, CPE),
    the NVD or CNA ranges of the same CVE are evaluated too when they name
    the same software, so that a source that disagrees is not missed:
      - same_cve_name: the product is the component's own name (the CNA of
        keras writing "tensorflow / keras");
      - same_cve_single_product: that source names one product only in
        this CVE;
      - repository: that one product is a repository of several packages
        (config/component_identity.json "repositories") and does not name
        this one - the CNA of CVE-2024-10940 writes "langchain-ai/langchain"
        for langchain-core: evaluated, never a proof, "a verifier" when it
        disagrees.
    Ranges of another ecosystem are never taken."""
    name = normalize_name("PyPI", component.get("name") or "")
    for gid, rs in by_group.items():
        if not any(how in ("purl", "name", "cpe", "cpe_table", "cna_name") for _, how in rs):
            continue
        seen = {r["id"] for r, _ in rs}
        others = [r for r in index.by_group.get(gid, [])
                  if r["id"] not in seen and r["ecosystem"] in (None, component.get("ecosystem"))
                  and r["source"] in ("nvd", "cna")]
        products = defaultdict(set)
        for r in index.by_group.get(gid, []):
            if r["source"] in ("nvd", "cna") and not r["ecosystem"]:
                vp = ((r["cpe_vendor"] or "").strip().lower(), (r["cpe_product"] or "").strip().lower())
                if not set(vp) & _PLACEHOLDER_NAMES:
                    products[r["source"]].add(vp)
        for r in others:
            vp = ((r["cpe_vendor"] or "").strip().lower(), (r["cpe_product"] or "").strip().lower())
            if set(vp) & _PLACEHOLDER_NAMES:
                continue
            if names_package(r["cpe_product"], name, r["cpe_vendor"]) or names_package(r["package_name"], name):
                rs.append((r, "same_cve_name"))
            elif not r["ecosystem"] and len(products[r["source"]]) == 1:
                kind = "cpe" if r["source"] == "nvd" else "cna"
                rs.append((r, "repository" if (kind,) + vp in repositories else "same_cve_single_product"))


CASE_FOUND = "vulnerabilities_found"
CASE_NONE_FOUND = "no_known_vulnerability_found"
CASE_NOT_COVERED = "not_covered"
CASES = (CASE_FOUND, CASE_NONE_FOUND, CASE_NOT_COVERED)


def unranged_vulnerabilities(conn) -> List[dict]:
    """Real vulnerabilities, not withdrawn, with a product and no range in their whole duplicate group."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    ranged = ("AND COALESCE(t.canonical_id, t.threat_id) NOT IN (SELECT DISTINCT COALESCE(t2.canonical_id, "
              "t2.threat_id) FROM affected_ranges r JOIN threats t2 ON t2.threat_id = r.threat_id)"
              if "affected_ranges" in tables else "")
    rows = conn.execute(
        "SELECT COALESCE(t.canonical_id, t.threat_id), t.threat_id, t.vendor, t.product, t.product_source "
        "FROM threats t WHERE COALESCE(t.is_synthetic, 0) = 0 AND t.item_type = 'vulnerability' "
        "AND t.product IS NOT NULL AND COALESCE(t.advisory_status, '') NOT IN ('rejected', 'withdrawn') "
        f"{ranged} ORDER BY 1, 2").fetchall()
    return [dict(zip(("group_id", "threat_id", "vendor", "product", "product_source"), r)) for r in rows]


def unranged_links(component: dict, rows: List[dict], identity: dict) -> Dict[str, tuple]:
    """{group_id: (link, row)} for the vulnerabilities with no range tied to the component:
    package - a package row (GHSA/OSV) of the same ecosystem and package;
    cpe     - the row's CPE vendor/product is listed for this package in the verified table
              (config/component_identity.json), or is the component's own CPE;
    cna     - the row's CNA vendor/product is listed for this package in the verified table."""
    eco, name = component.get("ecosystem"), component.get("name") or ""
    key = (eco, normalize_name(eco, name)) if eco else None
    ident = (identity.get("by_package") or {}).get(key) or {} if key else {}
    own = _cpe_vp(component.get("cpe"))
    out = {}
    for row in rows:
        src, vendor, product = row["product_source"], (row["vendor"] or "").lower(), row["product"]
        link = None
        if src == "package" and key and "/" in product:
            p_eco, p_name = product.split("/", 1)
            if p_eco.lower() == eco.lower() and normalize_name(eco, p_name) == key[1]:
                link = "package"
        elif src == "cpe" and ((vendor, product.lower()) in ident.get("cpe", ()) or own == (vendor, product.lower())):
            link = "cpe"
        elif src == "cna" and (vendor, product.lower()) in ident.get("cna", ()):
            link = "cna"
        if link and row["group_id"] not in out:
            out[row["group_id"]] = (link, row)
    return out


def evaluate(conn, components: List[dict], identity: Optional[dict] = None, ranges: Optional[List[dict]] = None):
    """Every component against every vulnerability whose ranges name it.
    -> {"components": [...], "summary": {...}}; nothing written."""
    identity = identity if identity is not None else load_identity()
    index = Index(ranges if ranges is not None else load_ranges(conn))
    unranged = unranged_vulnerabilities(conn)
    results, all_groups = [], set()
    for comp in components:
        found, ambiguous = candidates(comp, index, identity)
        by_group = defaultdict(list)
        for r, how in found:
            by_group[r["group_id"]].append((r, how))
        if not ambiguous:
            _same_group_names(comp, index, by_group, identity.get("repositories", frozenset()))
        all_groups |= set(by_group)
        findings = []
        for gid, rs in sorted(by_group.items()):
            j = judge(comp, rs, ambiguous)
            if j["verdict"]:
                findings.append({"vulnerability": gid, **j})
        # a vulnerability that names this product through a verified identity but has no range: never
        # ignored, "a verifier" (a group with a range is judged above, never counted twice)
        links = {} if ambiguous else unranged_links(comp, unranged, identity)
        for gid, (link, row) in sorted(links.items()):
            if gid in by_group:
                continue
            all_groups.add(gid)
            findings.append({"vulnerability": gid, "verdict": "to_verify", "reason": "no_version_range",
                             "reason_text": REASONS["no_version_range"], "link": link,
                             "installed": comp.get("version"), "version_spec": comp.get("version_spec"),
                             "fixed_versions": [], "sources_in": [], "sources_out": [],
                             "withdrawn_ranges_ignored": 0,
                             "evidence": [{"threat_id": row["threat_id"], "link": link, "vendor": row["vendor"],
                                           "product": row["product"], "product_source": row["product_source"]}]})
        results.append({"component": comp, "matched": bool(found) or bool(links), "findings": findings})
    info = groups_info(conn, all_groups) if all_groups else {}
    counts = defaultdict(int)
    for res in results:
        for f in res["findings"]:
            g = info.get(f["vulnerability"], {})
            f.update(reference=g.get("reference"), members=g.get("members", []), kev=g.get("kev"),
                     severity=g.get("severity"), severity_source=g.get("severity_source"),
                     cvss_score=g.get("cvss_score"), in_default_view=g.get("in_default_view", False))
            counts[f["verdict"]] += 1
        # three cases per component (maintainer decision 2026-12-24): vulnerabilities found (at
        # least one 'affected'); no known vulnerability found (the catalogue knows the component,
        # nothing proves it affected - its points to verify are listed with it); not covered (the
        # catalogue has no range for it: nothing can be said, which is not "safe")
        res["status"] = (CASE_FOUND if any(f["verdict"] == "affected" for f in res["findings"]) else
                         CASE_NONE_FOUND if res["matched"] else CASE_NOT_COVERED)
        res["to_verify"] = sum(1 for f in res["findings"] if f["verdict"] == "to_verify")
    cases = {c: sum(1 for r in results if r["status"] == c) for c in CASES}
    return {"components": results,
            "summary": {"components": len(results), "cases": cases,
                        "with_points_to_verify": sum(1 for r in results if r["to_verify"]),
                        "verdicts": dict(counts)}}
