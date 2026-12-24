"""
Vague E step 4: the verified table of component identities,
config/component_identity.json - which CPE (NVD) or CNA vendor / product
names the same software as a package of an ecosystem.

    python scripts/maintenance/build_component_identity_2026_12.py           # dry run: prints the table
    python scripts/maintenance/build_component_identity_2026_12.py --write   # writes config/component_identity.json

Read-only for the database. The proof of each entry is the vulnerabilities
themselves: the NVD record (CPE match) or the CNA record (vendor / product)
and the OSV record (ecosystem / package) of the SAME CVE, stored as one
duplicate group. An entry is kept when

  - the two names appear together in at least MIN_CVES distinct CVEs;
  - the CPE / CNA name points to one package: only the package(s) with the
    most CVEs for it are kept (NVD's langchain:langchain also appears with
    langchain-community, whose versions are not langchain's: 6 CVEs against
    20, left out; tensorflow and tensorflow-cpu, 22 and 22, both kept);
  - the package is not mostly about another name: the CPE / CNA name has at
    least SHARE of the CVEs of the package's best name (ray is both
    anyscale:ray and ray_project:ray);
  - placeholders ("n/a", "unknown", "*", "-") are never names;
  - a name that designates a REPOSITORY holding several packages (it
    appears in the same CVEs as two packages or more of one ecosystem:
    langchain-ai/langchain, langflow-ai/langflow...) identifies a package
    only when it names that precise package (its product, or the last part
    of it, is the package name: CNA "langchain-ai / langchain" for PyPI
    langchain). Otherwise the link is listed under "repository_links" and
    never used as an identity: the analysis says "a verifier" (maintainer
    rule, 2026-12-24). The repository names are listed in "repositories".

Each entry lists its count and up to five CVE ids with their links, so a
reader can check it at the source. product_aliases.json stays for the
display; it never decides an identity.
"""

import argparse
import json
import os
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.inventory import normalize_name  # noqa: E402

DEFAULT_DB = os.path.join(ROOT, "data", "threats.db")
OUT = os.path.join(ROOT, "config", "component_identity.json")
MIN_CVES = 2
SHARE = 0.5
PLACEHOLDERS = {"n/a", "na", "unknown", "*", "-", ""}


def build(conn) -> dict:
    rows = conn.execute(
        "SELECT r.source, r.ecosystem, r.package_name, r.cpe_vendor, r.cpe_product, "
        "COALESCE(t.canonical_id, t.threat_id) FROM affected_ranges r JOIN threats t ON t.threat_id = r.threat_id "
        "WHERE r.range_type != 'git' AND COALESCE(t.is_synthetic, 0) = 0 "
        "AND COALESCE(t.advisory_status, '') NOT IN ('rejected', 'withdrawn')").fetchall()
    groups = defaultdict(lambda: {"pkg": set(), "nvd": set(), "cna": set()})
    for source, eco, name, vendor, product, gid in rows:
        if source in ("osv", "cna") and eco and name:
            groups[gid]["pkg"].add((eco, normalize_name(eco, name)))
        if source == "nvd" and vendor and product:
            vp = (vendor.strip().lower(), product.strip().lower())
            if not set(vp) & PLACEHOLDERS:
                groups[gid]["nvd"].add(vp)
        if source == "cna" and not eco and vendor and product:
            vp = (vendor.strip().lower(), product.strip().lower())
            if not set(vp) & PLACEHOLDERS:
                groups[gid]["cna"].add(vp)
    pairs = {k: defaultdict(list) for k in ("nvd", "cna")}
    for gid, g in groups.items():
        if not str(gid).startswith("CVE-"):
            continue
        for kind in ("nvd", "cna"):
            for pkg in g["pkg"]:
                for vp in g[kind]:
                    pairs[kind][(pkg, vp)].append(gid)
    entries = defaultdict(lambda: {"cpe": [], "cna": [], "repository_links": []})
    repositories = []
    for kind, found in pairs.items():
        packages_of = defaultdict(set)
        for (pkg, vp) in found:
            packages_of[vp].add(pkg)
        repo = {vp: sorted(p) for vp, p in packages_of.items()
                if max(Counter(eco for eco, _ in p).values()) >= 2}
        for vp, pkgs in sorted(repo.items()):
            repositories.append({"kind": "cpe" if kind == "nvd" else "cna", "vendor": vp[0], "product": vp[1],
                                 "packages": [f"{eco}/{name}" for eco, name in pkgs]})
        by_vp, by_pkg = Counter(), Counter()
        for (pkg, vp), cves in found.items():
            by_vp[vp] = max(by_vp[vp], len(cves))
            by_pkg[pkg] = max(by_pkg[pkg], len(cves))
        for (pkg, vp), cves in sorted(found.items()):
            n = len(set(cves))
            if n < MIN_CVES or n < by_vp[vp] or n < SHARE * by_pkg[pkg]:
                continue
            sample = sorted(set(cves))[:5]
            if vp in repo and not names_package(vp, pkg):
                entries[pkg]["repository_links"].append({
                    "kind": "cpe" if kind == "nvd" else "cna", "vendor": vp[0], "product": vp[1], "cves": n,
                    "why": "names a repository of several packages, not this package"})
                continue
            entries[pkg]["cpe" if kind == "nvd" else "cna"].append({
                "vendor": vp[0], "product": vp[1], "cves": n,
                "proof": [{"cve": c, "nvd": f"https://nvd.nist.gov/vuln/detail/{c}",
                           "osv": f"https://osv.dev/vulnerability/{c}"} for c in sample]})
    out = [{"ecosystem": eco, "name": name, **{k: v for k, v in e.items() if v}}
           for (eco, name), e in sorted(entries.items()) if e["cpe"] or e["cna"] or e["repository_links"]]
    return {"about": "Verified component identities (Vague E step 4): a package of an ecosystem and the CPE "
                     "(NVD) or CNA vendor/product that name the same software. Proof per entry: CVEs whose NVD "
                     "or CNA record and OSV record were collected as one duplicate group. Generated by "
                     "scripts/maintenance/build_component_identity_2026_12.py; review before use.",
            "generated": date.today().isoformat(), "rule": {"min_cves": MIN_CVES, "share": SHARE},
            "repositories": repositories, "entries": out}


def names_package(vp, pkg) -> bool:
    """The vendor/product names this precise package: the product, its last path part, or "vendor/product"
    (an npm scope written as the vendor: "@modelcontextprotocol / server") is the package name (CPE
    underscores read as dashes)."""
    eco, name = pkg
    forms = (vp[1].split("/")[-1], f"{vp[0]}/{vp[1]}")
    return any(normalize_name(eco, f.replace("_", "-")) == name for f in forms)


def main() -> int:
    p = argparse.ArgumentParser(description="Build config/component_identity.json (dry run by default)")
    p.add_argument("--db", default=DEFAULT_DB)
    p.add_argument("--write", action="store_true")
    a = p.parse_args()
    conn = sqlite3.connect(f"file:{os.path.abspath(a.db)}?mode=ro", uri=True)
    try:
        table = build(conn)
    finally:
        conn.close()
    for e in table["entries"]:
        links = [f"cpe {x['vendor']}:{x['product']} ({x['cves']})" for x in e.get("cpe", [])]
        links += [f"cna {x['vendor']} / {x['product']} ({x['cves']})" for x in e.get("cna", [])]
        links += [f"REPOSITORY {x['kind']} {x['vendor']} / {x['product']} ({x['cves']}), not used"
                  for x in e.get("repository_links", [])]
        print(f"{e['ecosystem']}/{e['name']}: {', '.join(links)}")
    print(f"{len(table['entries'])} entries")
    if a.write:
        with open(OUT, "w", encoding="utf-8", newline="\n") as f:
            json.dump(table, f, indent=1, ensure_ascii=False)
            f.write("\n")
        print(f"written: {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
