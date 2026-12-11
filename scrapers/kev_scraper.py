"""
CISA Known Exploited Vulnerabilities (KEV) catalog (Vague D1bis).

Source: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
Licence: CC0 1.0 (https://www.cisa.gov/sites/default/files/licenses/kev/license.txt,
checked 2026-12-11) - no attribution required; the CISA logo / DHS seal may
not be used and no endorsement may be implied.

KEV is an ENRICHMENT, not a threat source: no row is inserted. Existing
rows whose CVE (threat_id, canonical_id or CVE alias - which covers GHSA
rows through their CVE aliases) is in the catalog get kev_date_added and
kev_ransomware_use (core/kev.py).
"""

import requests

from scrapers.base_scraper import BaseScraper

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class KEVScraper(BaseScraper):
    SOURCE_NAME = "CISA KEV"
    ITEM_LABEL = "KEV entries"
    DEFAULT_OUTPUT_FILE = "data/raw_kev.json"

    def __init__(self):
        super().__init__(base_url=KEV_URL)
        self.catalog_version = None

    def fetch(self, limit=None):
        """KEV entries as dicts (cve_id, date_added, ransomware_use, vendor,
        product, name). limit: first N entries (test collections)."""
        r = requests.get(KEV_URL, timeout=30, headers={"User-Agent": "AgentSecurityFramework"})
        r.raise_for_status()
        self.data = self.parse(r.json())
        if limit:
            self.data = self.data[:limit]
        return self.data

    def parse(self, doc):
        self.catalog_version = doc.get("catalogVersion")
        out = []
        for v in doc.get("vulnerabilities", []):
            cve = str(v.get("cveID") or "").strip().upper()
            if not cve.startswith("CVE-"):
                continue
            out.append({
                "cve_id": cve,
                "date_added": v.get("dateAdded"),
                "ransomware_use": v.get("knownRansomwareCampaignUse"),
                "vendor": v.get("vendorProject"),
                "product": v.get("product"),
                "name": v.get("vulnerabilityName"),
                "catalog_version": self.catalog_version,
            })
        return out
