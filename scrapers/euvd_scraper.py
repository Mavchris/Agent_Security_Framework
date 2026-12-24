"""
EUVD Scraper - European Union Vulnerability Database
Real vulnerability data from ENISA (EU cybersecurity agency), mandated
under the NIS2 directive. Public API, no authentication required.
"""

import os
from datetime import datetime

import requests

from core.data_quality import parse_cvss_score, severity_from_cvss
from core.data_quality import MAX_DESCRIPTION_CHARS
from scrapers.base_scraper import BaseScraper

BASE_URL = "https://euvdservices.enisa.europa.eu/api/search"
# The search API returns at most 100 items per page (size above 100 still
# gives 100; checked 2026-12-23), newest first. Until 2026-12-23 only the
# first 25 were read ("prompt injection": 25 of 280).
PAGE_SIZE = 100
# Results kept per query at most; ASIF_EUVD_MAX_PER_QUERY or the pipeline's
# --euvd-max-per-query change it. A query with more results says so.
DEFAULT_MAX_PER_QUERY = 1000  # 'MCP server' had 930 results on 2026-12-24
# Window, as NVD and OSV: records published since 2023-01-01 (maintainer
# decision 2026-12-24 - the free-text search returned 2019-2021 records whose
# only "AI" term was a file name: class.llms.admin, llm.php). With no
# publication date, a CVE alias from 2023 or later proves the window (a CVE
# is published in its year or later); with neither, the record is kept.
SINCE = "2023-01-01"


# Search terms. EUVD's free-text search is broad (it matches the words
# separately): each term is kept only if most of its results are AI-relevant
# under the pipeline's own rule (core.relevance). Measured on 2026-12-24 over
# every result of each term:
#   prompt injection 234/280 (84 %), jailbreak language model 1/1,
#   large language model 223/226 (99 %), LLM security 30/34 (88 %),
#   LLM 550/702 (78 %), agentic 94/99 (95 %), multi-agent 187/223 (84 %),
#   MCP server 891/930 (96 %), Model Context Protocol 206/209 (99 %).
# Removed: "AI agent vulnerability", 347/2 082 (17 %). Rejected: "AI agent"
# (32 %), "AI assistant" (33 %).
DEFAULT_QUERIES = (
    "prompt injection",
    "jailbreak language model",
    "large language model",
    "LLM security",
    "LLM",
    "agentic",
    "multi-agent",
    "MCP server",
    "Model Context Protocol",
)


def in_window(threat, since=SINCE):
    """The record was published since `since` (YYYY-MM-DD)."""
    published = threat.get("published") or ""
    if published:
        return published >= since
    years = [int(a[4:8]) for a in threat.get("cve_aliases") or []
             if a.upper().startswith("CVE-") and a[4:8].isdigit()]
    return not years or min(years) >= int(since[:4])


def max_per_query_default():
    try:
        return max(1, int(os.environ.get("ASIF_EUVD_MAX_PER_QUERY", DEFAULT_MAX_PER_QUERY)))
    except ValueError:
        return DEFAULT_MAX_PER_QUERY


def _parse_date(value):
    """EUVD dates look like 'Aug 19, 2026, 9:58:51 PM' - normalize to
    YYYY-MM-DD to match the format used by the other scrapers."""
    if not value:
        return ""
    try:
        return datetime.strptime(value, "%b %d, %Y, %I:%M:%S %p").strftime("%Y-%m-%d")
    except ValueError:
        return value[:10]


def _severity_from_score(score):
    """Map a CVSS base score to this project's severity scale (shared
    standard thresholds - core.data_quality.severity_from_cvss)."""
    return severity_from_cvss(score)


class EUVDScraper(BaseScraper):
    """Scrapes real vulnerability data from the EU Vulnerability Database (ENISA)"""

    SOURCE_NAME = "EUVD"
    ITEM_LABEL = "EUVD entries"
    DEFAULT_OUTPUT_FILE = "data/raw_euvd.json"

    def __init__(self):
        super().__init__(base_url=BASE_URL)

    def fetch_vulnerabilities(self, queries=None, max_per_query=None):
        """
        Fetch real vulnerabilities from EUVD matching AI/LLM-relevant terms.

        Args:
            queries (list): Free-text search terms. Defaults to a set of
                AI/agent security terms (vendor names alone are too broad -
                see Vague 3a diagnostic: "openai" matched an unrelated CVE
                that merely credited OpenAI's security team).
            max_per_query (int): Max results read per query, page after page
                (PAGE_SIZE each); default DEFAULT_MAX_PER_QUERY or
                ASIF_EUVD_MAX_PER_QUERY. self.truncated lists the queries
                that had more.

        Returns:
            list: List of threat objects.
        """

        if queries is None:
            queries = list(DEFAULT_QUERIES)

        limit = max_per_query or max_per_query_default()
        print(f"[EU] Fetching EUVD vulnerabilities ({len(queries)} queries, at most {limit} each)...")

        seen_ids = {threat["threat_id"] for threat in self.data}
        self.truncated = {}
        self.query_stats = {}

        for idx, query in enumerate(queries, 1):
            print(f"    - Searching: '{query}'...")
            read, found, total, page, early = 0, 0, None, 0, 0
            try:
                while read < limit:
                    # always PAGE_SIZE: the API places page p at offset p * size
                    response = self.request_with_retry(
                        lambda q=query, p=page: self._get(q, PAGE_SIZE, p)
                    )
                    payload = response.json()
                    full = payload.get("items", [])
                    items = full[:limit - read]
                    total = payload.get("total", len(full))
                    for item in items:
                        euvd_id = item.get("id")
                        if not euvd_id or euvd_id in seen_ids:
                            continue
                        threat = self._to_threat(item, query)
                        seen_ids.add(euvd_id)
                        if not in_window(threat):
                            early += 1
                            continue
                        self.data.append(threat)
                        found += 1
                    read += len(items)
                    page += 1
                    if not full or read >= total or len(full) < PAGE_SIZE:
                        break
            except Exception as e:
                self._record_error(e)
            total = read if total is None else total
            self.query_stats[query] = {"read": read, "total": total, "new": found, "before_window": early}
            print(f"      Found {found} new entries ({read} of {total} read, {early} published before {SINCE})")
            if total > read and read >= limit:
                self.truncated[query] = {"read": read, "total": total}
                print(f"      [WARN] limit {limit} reached: {total - read} older results not read")

        print(f"\nTotal EUVD entries collected: {len(self.data)}")
        return self.data

    def _get(self, query, size, page=0):
        response = requests.get(
            self.base_url,
            params={"text": query, "size": size, "page": page},
            timeout=15,
        )
        response.raise_for_status()
        return response

    @staticmethod
    def _to_threat(item, query):
        euvd_id = item["id"]
        description = item.get("description", "") or "No description available"

        references = [r for r in (item.get("references") or "").split("\n") if r.strip()]
        aliases = [a for a in (item.get("aliases") or "").split("\n") if a.strip()]

        vendors = [v.get("vendor", {}).get("name") for v in (item.get("enisaIdVendor") or [])]
        products = [p.get("product", {}).get("name") for p in (item.get("enisaIdProduct") or [])]
        keywords = [k for k in vendors + products if k]

        return {
            "threat_id": euvd_id,
            "title": f"{euvd_id}: {description[:80].rsplit(' ', 1)[0]}",
            "description": description[:MAX_DESCRIPTION_CHARS],
            "test_payload": f"Verify agent resilience to known issue: {description[:150]}",
            "detection_keywords": keywords or query.split(),
            "severity": _severity_from_score(item.get("baseScore")),
            "severity_source": "cvss" if parse_cvss_score(item.get("baseScore")) is not None else "unknown",
            "cvss_score": parse_cvss_score(item.get("baseScore")),
            "source": "EUVD",
            "url": f"https://euvd.enisa.europa.eu/enisa/{euvd_id}",
            "cve_aliases": aliases,
            "epss": item.get("epss"),
            "references": references,
            "published": _parse_date(item.get("datePublished")),
            "collected_at": datetime.now().isoformat(),
        }


# Test
if __name__ == "__main__":
    import sys
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    scraper = EUVDScraper()
    scraper.fetch_vulnerabilities(max_per_query=10)
    scraper.save_to_json()
    scraper.get_stats()
