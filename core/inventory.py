"""
Inventory of an agent's software components (Vague E, step 3).

An imported inventory file is UNTRUSTED data:
  - JSON or plain text only; XML (CycloneDX XML, SPDX RDF...) is refused;
  - size and number of entries are limited (MAX_BYTES, MAX_ENTRIES);
  - nothing is executed, installed or resolved: a requirement such as
    "-r other.txt", "-e .", a URL or a VCS link is skipped and reported,
    never followed; no dependency resolution over the network.

Accepted formats (provenance): CycloneDX JSON ('cyclonedx'), SPDX JSON
('spdx'), lock files package-lock.json ('package-lock') and poetry.lock
('poetry-lock', TOML read by the standard library), requirements.txt
('requirements'), package.json ('package-json'), manual entry ('manual'),
and the Ollama API /api/version of a REGISTERED agent ('ollama-api').

version_kind: 'exact' only when one version is pinned ("==1.2.3", a lock
file or an SBOM entry, "1.2.3" in package.json); a range (">=", "~=", "^",
"~", "*", "x") is 'range' and can only ever give "a verifier"; no version is
'unknown'. The model an agent runs (name, quantisation) is information about
the agent, never a software component.

Each scan keeps a copy of the inventory it evaluated (snapshot()), so that
the result can be replayed.
"""

import json
import re
from datetime import datetime, timezone
from typing import List, Optional
from urllib.parse import quote

MAX_BYTES = 5 * 1024 * 1024
MAX_ENTRIES = 5000

PROVENANCES = ("cyclonedx", "spdx", "package-lock", "poetry-lock", "requirements", "package-json", "manual",
               "ollama-api")
VERSION_KINDS = ("exact", "range", "unknown")

SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_components (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    ecosystem TEXT,
    purl TEXT,
    cpe TEXT,
    version TEXT,
    version_kind TEXT NOT NULL CHECK (version_kind IN ('exact', 'range', 'unknown')),
    version_spec TEXT,
    provenance TEXT NOT NULL,
    source_file TEXT,
    added_at TEXT NOT NULL,
    superseded_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_components_agent ON agent_components (agent_id, superseded_at);
"""


class InventoryRejected(ValueError):
    """The file is not accepted (format, size, entries); nothing is stored."""


def normalize_name(ecosystem: Optional[str], name: str) -> str:
    """PyPI: PEP 503 (lower case, runs of -_. become -). npm: lower case
    (scoped names keep their @scope/). Other ecosystems: as given."""
    name = (name or "").strip()
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "npm":
        return name.lower()
    return name


def purl_of(ecosystem: Optional[str], name: str, version: Optional[str]) -> Optional[str]:
    t = {"PyPI": "pypi", "npm": "npm", "Go": "golang", "crates.io": "cargo", "Maven": "maven",
         "RubyGems": "gem", "NuGet": "nuget", "Packagist": "composer"}.get(ecosystem or "")
    if not t or not name:
        return None
    n = normalize_name(ecosystem, name)
    if t == "npm" and n.startswith("@"):
        scope, _, rest = n.partition("/")
        path = f"{quote(scope)}/{quote(rest)}"
    else:
        path = quote(n, safe="/")
    return f"pkg:{t}/{path}" + (f"@{quote(version)}" if version else "")


def _component(name, ecosystem, version, kind, spec, provenance, purl=None, cpe=None):
    return {"name": normalize_name(ecosystem, name), "ecosystem": ecosystem,
            "purl": purl or (purl_of(ecosystem, name, version) if kind == "exact" else None),
            "cpe": cpe, "version": version if kind == "exact" else None, "version_kind": kind,
            "version_spec": spec, "provenance": provenance}


# ------------------------------------------------------------ guards

def _check_size(content):
    raw = content.encode("utf-8") if isinstance(content, str) else content
    if len(raw) > MAX_BYTES:
        raise InventoryRejected(f"file larger than {MAX_BYTES // (1024 * 1024)} MB")
    text = raw.decode("utf-8-sig", errors="strict") if isinstance(raw, bytes) else raw
    if text.lstrip().startswith("<"):
        raise InventoryRejected("XML is not accepted: export the SBOM as JSON")
    return text


def _json(text):
    try:
        return json.loads(text)
    except ValueError as e:
        raise InventoryRejected(f"not valid JSON ({e.msg})") from None


def _limit(items):
    if len(items) > MAX_ENTRIES:
        raise InventoryRejected(f"more than {MAX_ENTRIES} entries")
    return items


# ------------------------------------------------------------ formats

_PURL_TYPES = {"pypi": "PyPI", "npm": "npm", "golang": "Go", "cargo": "crates.io", "maven": "Maven",
               "gem": "RubyGems", "nuget": "NuGet", "composer": "Packagist"}


def _eco_from_purl(purl):
    m = re.match(r"pkg:([a-z]+)/", purl or "")
    return _PURL_TYPES.get(m.group(1)) if m else None


def parse_cyclonedx(text) -> List[dict]:
    doc = _json(text)
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise InventoryRejected("not a CycloneDX JSON document (bomFormat)")
    out = []
    for c in _limit(doc.get("components") or []):
        if not isinstance(c, dict) or not c.get("name"):
            continue
        if c.get("type") in ("machine-learning-model", "data"):
            continue  # a model or a dataset is not a software component
        purl = c.get("purl")
        version = c.get("version") or None
        out.append(_component(c["name"], _eco_from_purl(purl), version, "exact" if version else "unknown",
                              version, "cyclonedx", purl=purl, cpe=c.get("cpe")))
    return out


def parse_spdx(text) -> List[dict]:
    doc = _json(text)
    if not isinstance(doc, dict) or not str(doc.get("spdxVersion", "")).startswith("SPDX-"):
        raise InventoryRejected("not an SPDX JSON document (spdxVersion)")
    out = []
    for p in _limit(doc.get("packages") or []):
        if not isinstance(p, dict) or not p.get("name"):
            continue
        refs = p.get("externalRefs") or []
        purl = next((r.get("referenceLocator") for r in refs if r.get("referenceType") == "purl"), None)
        cpe = next((r.get("referenceLocator") for r in refs if str(r.get("referenceType", "")).startswith("cpe")),
                   None)
        version = p.get("versionInfo") or None
        if version in ("NOASSERTION", "NONE"):
            version = None
        out.append(_component(p["name"], _eco_from_purl(purl), version, "exact" if version else "unknown",
                              version, "spdx", purl=purl, cpe=cpe))
    return out


def parse_package_lock(text) -> List[dict]:
    doc = _json(text)
    if not isinstance(doc, dict) or "lockfileVersion" not in doc:
        raise InventoryRejected("not a package-lock.json (lockfileVersion)")
    out = []
    packages = doc.get("packages")
    if isinstance(packages, dict):  # lockfile v2/v3
        items = [(k, v) for k, v in packages.items() if k]
        for path, meta in _limit(items):
            name = meta.get("name") or path.split("node_modules/")[-1]
            if meta.get("link"):
                continue
            v = meta.get("version")
            out.append(_component(name, "npm", v, "exact" if v else "unknown", v, "package-lock"))
    else:  # lockfile v1
        deps = doc.get("dependencies") or {}
        for name, meta in _limit(list(deps.items())):
            v = (meta or {}).get("version")
            out.append(_component(name, "npm", v, "exact" if v else "unknown", v, "package-lock"))
    return out


def parse_poetry_lock(text) -> List[dict]:
    import tomllib
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise InventoryRejected(f"not a valid poetry.lock ({e})") from None
    out = []
    for p in _limit(doc.get("package") or []):
        if isinstance(p, dict) and p.get("name"):
            v = p.get("version")
            out.append(_component(p["name"], "PyPI", v, "exact" if v else "unknown", v, "poetry-lock"))
    return out


_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def parse_requirements(text):
    """-> (components, skipped lines with the reason). Never follows -r,
    -c, -e, URLs or VCS links."""
    out, skipped = [], []
    lines = [ln for ln in text.splitlines()]
    _limit([ln for ln in lines if ln.strip() and not ln.strip().startswith("#")])
    for ln in lines:
        s = ln.split(" #", 1)[0].strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("-") or "://" in s or s.startswith(("git+", "file:")) or " @ " in s:
            skipped.append({"line": s[:200], "reason": "option, file, URL or VCS reference: not followed"})
            continue
        s = s.split(";", 1)[0].strip()  # environment marker: ignored, the requirement is kept
        m = _REQ.match(s)
        if not m:
            skipped.append({"line": s[:200], "reason": "unreadable"})
            continue
        name, spec = m.group(1), m.group(3).replace(" ", "")
        pinned = re.fullmatch(r"===?([A-Za-z0-9._+!-]+)", spec)
        if pinned and "*" not in pinned.group(1):
            out.append(_component(name, "PyPI", pinned.group(1), "exact", spec, "requirements"))
        elif spec:
            out.append(_component(name, "PyPI", None, "range", spec, "requirements"))
        else:
            out.append(_component(name, "PyPI", None, "unknown", None, "requirements"))
    return out, skipped


_EXACT_NPM = re.compile(r"^=?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$")


def parse_package_json(text):
    doc = _json(text)
    if not isinstance(doc, dict):
        raise InventoryRejected("not a package.json object")
    out, skipped = [], []
    items = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        items += [(n, v, section) for n, v in (doc.get(section) or {}).items()]
    for name, spec, section in _limit(items):
        spec = str(spec).strip()
        if re.match(r"^(file:|link:|git|https?:|github:|workspace:|npm:)", spec) or "/" in spec:
            skipped.append({"line": f"{name}: {spec}"[:200], "reason": "local, alias, URL or VCS reference: not followed"})
            continue
        m = _EXACT_NPM.match(spec)
        if m:
            out.append(_component(name, "npm", m.group(1), "exact", spec, "package-json"))
        else:
            out.append(_component(name, "npm", None, "range" if spec else "unknown", spec or None, "package-json"))
    return out, skipped


def manual(name, version=None, ecosystem=None, cpe=None) -> dict:
    """A component typed by the user: exact only when a single version is given."""
    v = (version or "").strip() or None
    kind = "unknown" if v is None else ("range" if re.search(r"[<>=~^*,| ]|\bx\b", v) else "exact")
    return _component(name, ecosystem, v, kind, v, "manual", cpe=cpe)


def ollama_component(version_payload: dict) -> Optional[dict]:
    """The Ollama server itself, from GET <registered agent>/api/version.
    The model it serves is NOT a component."""
    v = (version_payload or {}).get("version")
    if not v or not isinstance(v, str):
        return None
    return _component("ollama", None, v, "exact", v, "ollama-api", cpe="cpe:2.3:a:ollama:ollama:" + v + ":*:*:*:*:*:*:*")


PARSERS = {"cyclonedx": parse_cyclonedx, "spdx": parse_spdx, "package-lock": parse_package_lock,
           "poetry-lock": parse_poetry_lock, "requirements": parse_requirements, "package-json": parse_package_json}


def detect(filename: str, text: str) -> str:
    base = (filename or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base == "package-lock.json":
        return "package-lock"
    if base == "package.json":
        return "package-json"
    if base == "poetry.lock":
        return "poetry-lock"
    if base.endswith(".txt") and "requirements" in base:
        return "requirements"
    if base.endswith(".json"):
        doc = _json(text)
        if isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX":
            return "cyclonedx"
        if isinstance(doc, dict) and str(doc.get("spdxVersion", "")).startswith("SPDX-"):
            return "spdx"
    raise InventoryRejected("unknown inventory format: CycloneDX or SPDX JSON, package-lock.json, poetry.lock, "
                            "requirements*.txt or package.json")


def import_file(filename: str, content) -> dict:
    """Parse an untrusted inventory file. -> {"provenance", "components",
    "skipped", "source_file"}. Raises InventoryRejected; never writes."""
    text = _check_size(content)
    kind = detect(filename, text)
    result = PARSERS[kind](text)
    comps, skipped = result if isinstance(result, tuple) else (result, [])
    base = (filename or "").replace("\\", "/").rsplit("/", 1)[-1][:200]
    for c in comps:
        c["source_file"] = base
    seen, unique = set(), []
    for c in comps:
        k = (c["ecosystem"], c["name"], c["version_spec"])
        if k not in seen:
            seen.add(k)
            unique.append(c)
    return {"provenance": kind, "components": unique, "skipped": skipped, "source_file": base}


def snapshot(components: List[dict], model: Optional[dict] = None) -> dict:
    """The inventory as evaluated by a scan (stored in its report_json)."""
    keys = ("name", "ecosystem", "purl", "cpe", "version", "version_kind", "version_spec", "provenance",
            "source_file")
    return {"taken_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "components": [{k: c.get(k) for k in keys} for c in components],
            "model": model, "note": "the model is information about the agent, not a software component"}


# ------------------------------------------------------------ storage (agent_components)
# Nothing is ever deleted: a new import of the same file (same provenance and file name), a new manual
# entry for the same component or a new Ollama version marks the rows it replaces superseded_at; the
# current inventory is the rows without superseded_at. Each scan keeps its own snapshot().

_FIELDS = ("name", "ecosystem", "purl", "cpe", "version", "version_kind", "version_spec", "provenance",
           "source_file")


def _same(row: dict, c: dict) -> bool:
    return all((row.get(k) or None) == (c.get(k) or None) for k in _FIELDS)


def current(conn, agent_id: int) -> List[dict]:
    """The agent's current inventory."""
    cur = conn.execute(f"SELECT id, {', '.join(_FIELDS)}, added_at FROM agent_components "
                       "WHERE agent_id = ? AND superseded_at IS NULL ORDER BY name, id", (agent_id,))
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def _replaced(existing: List[dict], c: dict) -> List[dict]:
    """The current rows that the new component c replaces."""
    if c["provenance"] in ("manual", "ollama-api"):
        return [r for r in existing if r["provenance"] == c["provenance"]
                and (r["ecosystem"] or None) == (c.get("ecosystem") or None) and r["name"] == c["name"]]
    return [r for r in existing if r["provenance"] == c["provenance"]
            and (r["source_file"] or None) == (c.get("source_file") or None)]


def store(conn, agent_id: int, components: List[dict], source_file: Optional[str] = None) -> dict:
    """Add components to the agent's inventory (one transaction). -> {"added", "unchanged", "superseded"}.
    A file import replaces the earlier import of the same file: what it no longer lists is superseded."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    comps = [{**c, "source_file": c.get("source_file") or source_file} for c in components]
    existing = current(conn, agent_id)
    keep_ids, added, stale = set(), 0, {}
    for c in comps:
        same = [r for r in existing if _same(r, c)]
        if same:
            keep_ids.update(r["id"] for r in same)
            continue
        for r in _replaced(existing, c):
            stale[r["id"]] = r
        conn.execute(f"INSERT INTO agent_components (agent_id, {', '.join(_FIELDS)}, added_at) "
                     f"VALUES (?, {', '.join('?' for _ in _FIELDS)}, ?)",
                     (agent_id, *[c.get(k) for k in _FIELDS], now))
        added += 1
    # a file import: what the file no longer lists is replaced too
    files = {(c["provenance"], c.get("source_file")) for c in comps if c["provenance"] not in ("manual", "ollama-api")}
    for r in existing:
        if (r["provenance"], r["source_file"]) in files and r["id"] not in keep_ids:
            stale[r["id"]] = r
    for rid in stale:
        if rid not in keep_ids:
            conn.execute("UPDATE agent_components SET superseded_at = ? WHERE id = ?", (now, rid))
    conn.commit()
    return {"added": added, "unchanged": len(keep_ids),
            "superseded": len([r for r in stale if r not in keep_ids])}
