"""
The default view of the threats table - one definition, used by the API,
the dashboards, the agent scanner and scripts/audit_counts.py (Vague D1
part 5, step 1).

By default a row is shown and counted only if it is
  - real          (is_synthetic = 0: not a placeholder of Censys / OpenCTI / MISP)
  - relevant      (ai_relevant = 1)
  - unique        (duplicate_of IS NULL: the reference row of its duplicate group)
  - from a source in use (not in core.data_quality.DISABLED_SOURCES, no
                  "source_disabled" marker)
  - still published (advisory_status not 'rejected' or 'withdrawn' at its
                  source - Vague E step 2; NULL = never checked, shown)
Each exclusion can be lifted explicitly (include_synthetic,
include_duplicates, include_non_relevant, include_disabled_sources,
include_withdrawn); a view
with any of them on says so (View.inclusions), and the pages show a banner.

The clause has no parameters: the column names and the source list are
constants of this module, never user input.
"""

import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from core.data_quality import DISABLED_SOURCES

INCLUSIONS = ("include_synthetic", "include_duplicates", "include_non_relevant", "include_disabled_sources",
              "include_withdrawn")
# advisory_status values left out by default (core.advisory_updates.EXCLUDED_STATUSES).
WITHDRAWN_STATUSES = ("rejected", "withdrawn")

_DISABLED = ", ".join("'" + s.replace("'", "''") + "'" for s in sorted(DISABLED_SOURCES)) or "''"
# One clause per exclusion; the key is the inclusion that lifts it.
_CLAUSES: Dict[str, str] = {
    "include_synthetic": "COALESCE(is_synthetic, 0) = 0",
    "include_duplicates": "duplicate_of IS NULL",
    "include_non_relevant": "ai_relevant = 1",
    "include_disabled_sources": (f"source NOT IN ({_DISABLED}) "
                                 "AND COALESCE(record_flags, '') NOT LIKE '%\"source_disabled\"%'"),
    "include_withdrawn": ("COALESCE(advisory_status, '') NOT IN ("
                          + ", ".join(f"'{s}'" for s in WITHDRAWN_STATUSES) + ")"),
}
# What each exclusion leaves out, for the banner and the API.
EXCLUSION_LABELS = {
    "include_synthetic": "synthetic placeholder rows",
    "include_duplicates": "duplicates linked to another row",
    "include_non_relevant": "rows not relevant to AI security",
    "include_disabled_sources": "rows of disabled sources",
    "include_withdrawn": "advisories rejected or withdrawn at their source",
}


@dataclass(frozen=True)
class View:
    include_synthetic: bool = False
    include_duplicates: bool = False
    include_non_relevant: bool = False
    include_disabled_sources: bool = False
    include_withdrawn: bool = False
    clauses: List[str] = field(default_factory=list, compare=False)

    @property
    def where(self) -> str:
        """SQL condition on the threats table (no parameters)."""
        return " AND ".join(f"({c})" for c in self.clauses) or "1 = 1"

    @property
    def inclusions(self) -> List[str]:
        """Exclusions lifted in this view (empty = the default view)."""
        return [k for k in INCLUSIONS if getattr(self, k)]

    @property
    def is_default(self) -> bool:
        return not self.inclusions

    def describe(self) -> dict:
        return {"default": self.is_default,
                "included": [EXCLUSION_LABELS[k] for k in self.inclusions],
                "excluded": [EXCLUSION_LABELS[k] for k in INCLUSIONS if not getattr(self, k)],
                **{k: getattr(self, k) for k in INCLUSIONS}}


def default_view(include_synthetic=False, include_duplicates=False, include_non_relevant=False,
                 include_disabled_sources=False, include_withdrawn=False) -> View:
    flags = {"include_synthetic": bool(include_synthetic), "include_duplicates": bool(include_duplicates),
             "include_non_relevant": bool(include_non_relevant),
             "include_disabled_sources": bool(include_disabled_sources),
             "include_withdrawn": bool(include_withdrawn)}
    return View(**flags, clauses=[_CLAUSES[k] for k, on in flags.items() if not on])


def exclusion_reasons(row) -> List[str]:
    """Why the default view leaves this row out (empty: it is shown).
    For a record opened by its id, which stays readable when excluded."""
    reasons = []
    if row.get("is_synthetic"):
        reasons.append(EXCLUSION_LABELS["include_synthetic"])
    if row.get("duplicate_of") is not None:
        reasons.append(EXCLUSION_LABELS["include_duplicates"])
    if row.get("ai_relevant") != 1:
        reasons.append(EXCLUSION_LABELS["include_non_relevant"])
    flags = row.get("record_flags")
    try:
        flags = json.loads(flags) if isinstance(flags, str) else (flags or [])
    except ValueError:
        flags = []
    if row.get("source") in DISABLED_SOURCES or "source_disabled" in flags:
        reasons.append(EXCLUSION_LABELS["include_disabled_sources"])
    if row.get("advisory_status") in WITHDRAWN_STATUSES:
        reasons.append(EXCLUSION_LABELS["include_withdrawn"])
    return reasons


def view_from_params(params: Optional[dict]) -> View:
    """View from query parameters / a dict ("1", "true", True -> on)."""
    params = params or {}
    on = lambda v: str(v).strip().lower() in ("1", "true", "yes", "on")  # noqa: E731
    return default_view(**{k: on(params.get(k, False)) for k in INCLUSIONS})
