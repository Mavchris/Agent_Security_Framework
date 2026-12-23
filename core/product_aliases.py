"""
Display normalisation of product names (config/product_aliases.json).

The database keeps the raw product name; this module only decides which
"product" a row counts for in the product figures and in the catalogue's
product filter:
- by default a product is its lower-cased raw name (as before);
- a group joins raw names proven to be the same project
  ("npm/openclaw" and "openclaw" -> "openclaw");
- a name split by vendor is one generic name used by different vendors
  ("mcp_server" of GitHub and of Jenkins): each vendor is its own product,
  keyed "name (vendor)", and "name (?)" when the vendor is not given.

A product key gives back an SQL condition (key_condition) so a filter or an
exclusion selects exactly the rows the figures counted under that key.
"""

import functools
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALIASES_PATH = os.path.join(ROOT, "config", "product_aliases.json")
ECOSYSTEM = re.compile(r"^(pypi|npm|go|maven|crates\.io|packagist|rubygems|nuget)/", re.I)
NO_VENDOR = "?"
_SPLIT_KEY = re.compile(r"^(?P<name>.+) \((?P<vendor>[^()]+)\)$")


def read_aliases(path=ALIASES_PATH):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


@functools.lru_cache(maxsize=1)
def aliases():
    return read_aliases()


def member_index(conf):
    """raw lower-cased name -> group; raises on a name in two groups, or in a
    group and in the vendor split."""
    idx = {}
    for group, entry in conf.get("groups", {}).items():
        for m in entry["members"]:
            if m in idx:
                raise ValueError(f"{m!r} is in two groups: {idx[m]} and {group}")
            idx[m] = group
    for name in conf.get("split_by_vendor", {}):
        if name in idx:
            raise ValueError(f"{name!r} is both in group {idx[name]} and split by vendor")
    return idx


def ecosystem(raw):
    m = ECOSYSTEM.match(raw or "")
    return m.group(1).lower() if m else None


class Products:
    """Product keys for one alias configuration."""

    def __init__(self, conf=None):
        self.conf = conf if conf is not None else aliases()
        self.idx = member_index(self.conf)
        self.split = set(self.conf.get("split_by_vendor", {}))
        self.members = {}
        for n, g in self.idx.items():
            self.members.setdefault(g, []).append(n)

    def key(self, product, vendor=None):
        if product is None:
            return None
        n = product.lower()
        if n in self.split:
            return f"{n} ({(vendor or '').strip().lower() or NO_VENDOR})"
        return self.idx.get(n, n)

    def key_condition(self, key):
        """(sql, args) selecting the rows counted under this product key."""
        k = (key or "").strip().lower()
        m = _SPLIT_KEY.match(k)
        if m and m.group("name") in self.split:
            v = m.group("vendor")
            if v == NO_VENDOR:
                return ("(lower(product) = ? AND (vendor IS NULL OR trim(vendor) = ''))", [m.group("name")])
            return ("(lower(product) = ? AND lower(trim(vendor)) = ?)", [m.group("name"), v])
        names = sorted(self.members.get(k, [k]))
        return (f"(lower(product) IN ({','.join('?' * len(names))}))", names)


def display_names(keys):
    """key -> name shown: the key without its ecosystem prefix ("pypi/torch" ->
    "torch"), unless another key would then read the same - then both keep
    their full key, as nothing proves they are one product."""
    keys = list(keys)
    short = {k: ECOSYSTEM.sub("", k) for k in keys}
    seen = {}
    for k, s in short.items():
        seen.setdefault(s, []).append(k)
    return {k: (s if len(seen[s]) == 1 else k) for k, s in short.items()}


def products(conf=None):
    return Products(conf) if conf is not None else _default()


@functools.lru_cache(maxsize=1)
def _default():
    return Products()
