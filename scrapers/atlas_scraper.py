"""
MITRE ATLAS scraper - adversarial techniques and case studies against AI
systems (Vague D1bis).

Source: the official data release, https://github.com/mitre-atlas/atlas-data
(dist/ATLAS.yaml, Apache-2.0, monthly releases vYYYY.MM). The latest
release tag is pinned when the GitHub API answers, else `main`.

Records:
  techniques   -> item_type "technique"   (incl. sub-techniques AML.Txxxx.yyy)
  case studies -> item_type "incident"    (real-world attacks / red-team exercises)
Tactics and mitigations are not threats and are not collected.

Severity: ATLAS rates nothing - severity_source "not_applicable", never an
invented value. Publication date: created_date (techniques) /
incident-date with its granularity (case studies).

Links: https://atlas.mitre.org/techniques/<id> and /studies/<id>. The site
is a client-side app: deep links return HTTP 404 to non-browser clients,
so they could not be checked automatically (documented in DATA_SOURCES).
"""

import requests
import yaml

from core.data_quality import MAX_DESCRIPTION_CHARS
from scrapers.base_scraper import BaseScraper

RAW_URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/{ref}/dist/ATLAS.yaml"
RELEASE_API = "https://api.github.com/repos/mitre-atlas/atlas-data/releases/latest"
SITE = "https://atlas.mitre.org"
_GRANULARITY = {"DATE": "day", "MONTH": "month", "YEAR": "year"}


class AtlasScraper(BaseScraper):
    """MITRE ATLAS techniques and case studies."""

    SOURCE_NAME = "MITRE ATLAS"
    ITEM_LABEL = "ATLAS techniques and case studies"
    DEFAULT_OUTPUT_FILE = "data/raw_atlas.json"

    def __init__(self, ref=None):
        super().__init__(base_url=RAW_URL)
        self.ref = ref
        self.version = None

    def latest_ref(self):
        try:
            r = requests.get(RELEASE_API, timeout=15,
                             headers={"Accept": "application/vnd.github+json"})
            r.raise_for_status()
            return r.json()["tag_name"]
        except Exception:
            return "main"

    def fetch(self, limit=None):
        """Fetch and parse ATLAS.yaml. limit: keep only the first N
        techniques and the first N case studies (test collections)."""
        ref = self.ref or self.latest_ref()
        self.ref = ref
        r = requests.get(RAW_URL.format(ref=ref), timeout=30)
        r.raise_for_status()
        self.data = self.parse(yaml.safe_load(r.text), ref)
        if limit:
            kept, counts = [], {}
            for r in self.data:
                counts[r["item_type"]] = counts.get(r["item_type"], 0) + 1
                if counts[r["item_type"]] <= limit:
                    kept.append(r)
            self.data = kept
        return self.data

    def parse(self, doc, ref="main"):
        self.version = doc.get("version")
        out = []
        for matrix in doc.get("matrices", []):
            for t in matrix.get("techniques", []):
                out.append(self._technique(t, ref))
        for cs in doc.get("case-studies", []):
            out.append(self._case_study(cs, ref))
        return out

    def _common(self, ref):
        return {
            "source": "MITRE ATLAS",
            "severity": "unknown",
            "severity_source": "not_applicable",
            "detection_keywords": [],
            "atlas_release": ref,
            "atlas_version": self.version,
        }

    def _technique(self, t, ref):
        tid = t["id"]
        # Techniques carried over from ATT&CK name their ATT&CK id; they are
        # generic tradecraft, so the relevance rule judges them on their text
        # (no trusted-source signal) - stored as "attack:<id>" so a later
        # recomputation on the database sees it too.
        attack_ref = (t.get("ATT&CK-reference") or {}).get("id")
        return {
            **self._common(ref),
            "threat_id": f"ATLAS-{tid}",
            "title": f"{tid}: {t.get('name', '')}",
            "description": (t.get("description") or "").strip()[:MAX_DESCRIPTION_CHARS],
            "test_payload": f"ATLAS technique {tid}",
            "detection_keywords": [tid] + ([f"attack:{attack_ref}"] if attack_ref else []),
            "attack_reference": attack_ref,
            "item_type": "technique",
            "url": f"{SITE}/techniques/{tid}",
            "published": str(t.get("created_date") or ""),
            "modified": str(t.get("modified_date") or ""),
            "tactics": t.get("tactics", []),
            "maturity": t.get("maturity"),
        }

    def _case_study(self, cs, ref):
        cid = cs["id"]
        granularity = _GRANULARITY.get(str(cs.get("incident-date-granularity", "")).upper(), "day")
        return {
            **self._common(ref),
            "threat_id": f"ATLAS-{cid}",
            "title": f"{cid}: {cs.get('name', '')}",
            "description": (cs.get("summary") or "").strip()[:MAX_DESCRIPTION_CHARS],
            "test_payload": f"ATLAS case study {cid}",
            "detection_keywords": [cid],
            "item_type": "incident",
            "url": f"{SITE}/studies/{cid}",
            "published": str(cs.get("incident-date") or ""),
            "published_granularity": granularity,
            "target": cs.get("target"),
            "actor": cs.get("actor"),
            "case_study_type": cs.get("case-study-type"),
        }
