"""
Version comparators for the component analysis (Vague E, step 4).

One comparator per kind of version, never a guess:

  pep440  - PyPI, with packaging.version (PEP 440: 1.0rc1 < 1.0 < 1.0.post1,
            "1.0" == "1.0.0", a leading "v" accepted);
  semver  - npm, Go, crates.io: Semantic Versioning 2.0.0 precedence
            (MAJOR.MINOR.PATCH, then pre-release identifiers: a version with
            a pre-release comes before the same version without one; build
            metadata ignored). A leading "v" or "=" is accepted (Go writes
            v1.2.3); anything shorter than three numbers is unreadable;
  cpe     - versions published in CPE matches (NVD) and CNA records with no
            package ecosystem: numbers separated by dots only ("2.10.3", a
            leading "v" accepted),
            compared number by number, a missing number counting as 0
            ("1.2" == "1.2.0"). Letters, dashes or dates in another form
            make the version unreadable: "a verifier", never compared as text.

Any other ecosystem (Maven, NuGet, Packagist, RubyGems...) has no
comparator yet: its ranges give "a verifier" (Unreadable). Nothing here
reads the network or the database.
"""

import re
from functools import cmp_to_key
from typing import Optional

from packaging.version import InvalidVersion, Version


class Unreadable(ValueError):
    """The version cannot be compared with this comparator: "a verifier"."""


SEMVER_ECOSYSTEMS = ("npm", "Go", "crates.io")
_SEMVER = re.compile(r"^[v=]?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
                     r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$")
_CPE = re.compile(r"^v?(\d+(?:\.\d+)*)$")


def comparator_for(ecosystem: Optional[str]) -> Optional[str]:
    """'pep440', 'semver', or None (no comparator: "a verifier")."""
    if ecosystem == "PyPI":
        return "pep440"
    if ecosystem in SEMVER_ECOSYSTEMS:
        return "semver"
    return None


def _pep440(v: str) -> Version:
    try:
        return Version(str(v).strip())
    except InvalidVersion:
        raise Unreadable(f"not a PEP 440 version: {v!r}") from None


def _semver(v: str):
    m = _SEMVER.match(str(v).strip())
    if not m:
        raise Unreadable(f"not a semantic version: {v!r}")
    pre = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in m.group(4).split(".")) if m.group(4) else None
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), pre


def _cmp_semver(a, b) -> int:
    if a[:3] != b[:3]:
        return -1 if a[:3] < b[:3] else 1
    pa, pb = a[3], b[3]
    if pa == pb:
        return 0
    if pa is None:          # 1.0.0 > 1.0.0-rc.1
        return 1
    if pb is None:
        return -1
    for x, y in zip(pa, pb):
        if x != y:
            return -1 if x < y else 1  # numeric identifiers (0, n) before alphanumeric (1, s)
    return (len(pa) > len(pb)) - (len(pa) < len(pb))


def _cpe(v: str):
    m = _CPE.match(str(v).strip())
    if not m:
        raise Unreadable(f"not a dotted numeric version: {v!r}")
    return [int(x) for x in m.group(1).split(".")]


def compare(kind: str, a: str, b: str) -> int:
    """-1, 0 or 1. Raises Unreadable when either version cannot be read."""
    if kind == "pep440":
        va, vb = _pep440(a), _pep440(b)
        return (va > vb) - (va < vb)
    if kind == "semver":
        return _cmp_semver(_semver(a), _semver(b))
    if kind == "cpe":
        xa, xb = _cpe(a), _cpe(b)
        n = max(len(xa), len(xb))
        xa, xb = xa + [0] * (n - len(xa)), xb + [0] * (n - len(xb))
        return (xa > xb) - (xa < xb)
    raise Unreadable(f"no comparator {kind!r}")


def readable(kind: str, v: str) -> bool:
    try:
        compare(kind, v, v)
        return True
    except Unreadable:
        return False


def sort_key(kind: str):
    """A key to sort readable versions (the smallest fixed version first)."""
    return cmp_to_key(lambda a, b: compare(kind, a, b))
