"""
NVD Scraper - National Vulnerability Database (NIST), CVE API 2.0.

Fetches CVEs that mention AI/LLM terms, published since the last
collection, instead of the old unfiltered request (startIndex=0 only)
that returned the same 200 oldest CVEs (CVE-1999-*) on every run.

How it queries (behaviour checked against the live API, 2026-12-10):
- one keywordSearch per AI term (NVD ANDs the words of a keywordSearch,
  so multi-word terms use keywordExactMatch to match the phrase);
- pubStartDate/pubEndDate window starting at the last successful
  collection (stored in data/nvd_state.json) minus STATE_OVERLAP (2 days,
  for CVEs indexed some minutes after their publication time); NVD rejects windows over
  120 days ("Date range cannot exceed 120 days"), so longer spans are
  split into consecutive windows;
- pagination with startIndex / resultsPerPage (max 2000) until
  totalResults is reached;
- optional API key from the NVD_API_KEY environment variable (header
  "apiKey" - never hardcoded); NVD's published rate limits are 5 requests
  per rolling 30 s without a key and 50 with one, so requests are spaced
  6 s apart without a key and 0.6 s with one; 403/429/5xx are retried
  with backoff.
The state only advances when every request of the run succeeded and no
result was dropped by max_results, so nothing is silently skipped.
"""

import json
import os
import time
from datetime import datetime, timedelta, timezone

import requests
from dotenv import load_dotenv

from core.data_quality import parse_cvss_score, severity_from_cvss
from core.data_quality import MAX_DESCRIPTION_CHARS, real_cwe_ids
from core.range_sources import trim_nvd
from scrapers.base_scraper import BaseScraper

# NVD_API_KEY may live in config/.env.local (git-ignored, like the other
# credentials); an environment variable already set wins (override=False).
load_dotenv("config/.env.local", override=False)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_WINDOW_DAYS = 120
RESULTS_PER_PAGE = 2000
DEFAULT_STATE_FILE = "data/nvd_state.json"
DEFAULT_LOOKBACK_DAYS = 120
# A CVE can enter NVD's search index some minutes after its publication time:
# on 2026-12-23 CVE-2026-128527, published 22:19, was not yet searchable when
# the run of 22:26 ended, and the next run would have started after it. Each
# run therefore starts this long before the saved state; CVEs already stored
# are skipped by the pipeline (threat_id).
STATE_OVERLAP = timedelta(days=2)

# AI/LLM terms searched in CVE descriptions (one request series each).
AI_KEYWORDS = [
    "LLM",
    "large language model",
    "language model",
    "prompt injection",
    "machine learning",
    "artificial intelligence",
    "AI agent",
    "Model Context Protocol",
    "MCP server",
    "LangChain",
    "Hugging Face",
    "vLLM",
    "Ollama",
    "chatbot",
    "ChatGPT",
    "OpenAI",
]

# Metric keys in order of preference (newest CVSS version first).
_CVSS_METRICS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
_NVD_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.000"


class NVDRetryableError(Exception):
    """403 (NVD's rate-limit answer), 429 or 5xx - worth retrying."""


class NVDScraper(BaseScraper):
    """AI-related CVEs from the NVD API 2.0, incremental by publication date."""

    SOURCE_NAME = "NVD"
    ITEM_LABEL = "NVD CVEs"
    DEFAULT_OUTPUT_FILE = "data/raw_nvd.json"

    def __init__(self, state_file=DEFAULT_STATE_FILE, api_key=None, sleep=time.sleep,
                 now=None):
        super().__init__(base_url=NVD_URL)
        self.state_file = state_file
        self.api_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
        self._sleep = sleep
        self._now = now or (lambda: datetime.now(timezone.utc))
        self.request_count = 0
        self.truncated = False
        # Per keyword: CVEs NVD reported, and CVEs first seen via that keyword
        # (helps spot keywords that mostly bring noise).
        self.keyword_stats = {}

    # ---------------------------------------------------------------- state

    def load_state(self):
        try:
            with open(self.state_file, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def save_state(self, collected_until):
        os.makedirs(os.path.dirname(self.state_file) or ".", exist_ok=True)
        with open(self.state_file, "w", encoding="utf-8") as f:
            json.dump({"last_collected_until": collected_until.strftime(_NVD_TIME_FORMAT),
                       "updated_at": self._now().isoformat()}, f, indent=2)

    def collection_start(self, lookback_days=DEFAULT_LOOKBACK_DAYS):
        last = self.load_state().get("last_collected_until")
        if last:
            try:
                return datetime.strptime(last, _NVD_TIME_FORMAT).replace(tzinfo=timezone.utc) - STATE_OVERLAP
            except ValueError:
                pass
        return self._now() - timedelta(days=lookback_days)

    @staticmethod
    def windows(start, end, max_days=MAX_WINDOW_DAYS):
        """Consecutive [start, end] windows of at most max_days."""
        out = []
        cursor = start
        while cursor < end:
            stop = min(cursor + timedelta(days=max_days), end)
            out.append((cursor, stop))
            cursor = stop
        return out

    # -------------------------------------------------------------- requests

    @property
    def request_interval(self):
        return 0.6 if self.api_key else 6.0

    def _get_page(self, keyword, win_start, win_end, start_index):
        params = {
            "keywordSearch": keyword,
            "pubStartDate": win_start.strftime(_NVD_TIME_FORMAT),
            "pubEndDate": win_end.strftime(_NVD_TIME_FORMAT),
            "resultsPerPage": RESULTS_PER_PAGE,
            "startIndex": start_index,
        }
        if " " in keyword:
            params["keywordExactMatch"] = ""
        headers = {"apiKey": self.api_key} if self.api_key else {}

        def call():
            if self.request_count:
                self._sleep(self.request_interval)
            self.request_count += 1
            response = requests.get(self.base_url, params=params, headers=headers, timeout=30)
            if response.status_code in (403, 429) or response.status_code >= 500:
                raise NVDRetryableError(f"NVD HTTP {response.status_code}")
            response.raise_for_status()
            return response.json()

        return self.request_with_retry(call, retries=3, base_delay=self.request_interval,
                                       retry_on=(NVDRetryableError, requests.exceptions.ConnectionError,
                                                 requests.exceptions.Timeout))

    def fetch_modified(self, start, end, wanted=None, max_results=20000):
        """Vague E step 2: CVE records MODIFIED between start and end
        (lastModStartDate / lastModEndDate, no keyword), in windows of at
        most MAX_WINDOW_DAYS, every page. wanted: a set of CVE ids to keep
        (the stored ones); others are dropped. -> list of 'cve' objects.
        Read-only: the update itself is core.advisory_updates."""
        headers = {"apiKey": self.api_key} if self.api_key else {}
        out, seen = [], 0
        for win_start, win_end in self.windows(start, end):
            index = 0
            while True:
                params = {"lastModStartDate": win_start.strftime(_NVD_TIME_FORMAT),
                          "lastModEndDate": win_end.strftime(_NVD_TIME_FORMAT),
                          "resultsPerPage": RESULTS_PER_PAGE, "startIndex": index}

                def call(params=params):
                    if self.request_count:
                        self._sleep(self.request_interval)
                    self.request_count += 1
                    response = requests.get(self.base_url, params=params, headers=headers, timeout=30)
                    if response.status_code in (403, 429) or response.status_code >= 500:
                        raise NVDRetryableError(f"NVD HTTP {response.status_code}")
                    response.raise_for_status()
                    return response.json()

                page = self.request_with_retry(call, retries=3, base_delay=self.request_interval,
                                               retry_on=(NVDRetryableError, requests.exceptions.ConnectionError,
                                                         requests.exceptions.Timeout))
                vulns = page.get("vulnerabilities") or []
                seen += len(vulns)
                out += [v["cve"] for v in vulns if v.get("cve") and (wanted is None or v["cve"].get("id") in wanted)]
                total = int(page.get("totalResults", 0))
                index += int(page.get("resultsPerPage", 0)) or RESULTS_PER_PAGE
                if not vulns or index >= total or seen >= max_results:
                    break
            if seen >= max_results:
                break
        return out

    def fetch_cve(self, cve_id):
        """The NVD 'cve' object of one CVE (cveId lookup), or None if NVD does not
        know it. Same key / spacing / retry policy as the keyword search; used for
        the version ranges of rows from other sources (core.range_sources)."""
        headers = {"apiKey": self.api_key} if self.api_key else {}

        def call():
            if self.request_count:
                self._sleep(self.request_interval)
            self.request_count += 1
            response = requests.get(self.base_url, params={"cveId": cve_id}, headers=headers, timeout=30)
            if response.status_code == 404:
                return {}
            if response.status_code in (403, 429) or response.status_code >= 500:
                raise NVDRetryableError(f"NVD HTTP {response.status_code}")
            response.raise_for_status()
            return response.json()

        page = self.request_with_retry(call, retries=3, base_delay=self.request_interval,
                                       retry_on=(NVDRetryableError, requests.exceptions.ConnectionError,
                                                 requests.exceptions.Timeout))
        return next((v.get("cve") for v in page.get("vulnerabilities", [])
                     if (v.get("cve") or {}).get("id") == cve_id), None)

    def fetch_cve_description(self, cve_id):
        """Full English description of one CVE (cveId lookup), or None.
        Same key / spacing / retry policy as the keyword search."""
        headers = {"apiKey": self.api_key} if self.api_key else {}

        def call():
            if self.request_count:
                self._sleep(self.request_interval)
            self.request_count += 1
            response = requests.get(self.base_url, params={"cveId": cve_id}, headers=headers, timeout=30)
            if response.status_code in (403, 429) or response.status_code >= 500:
                raise NVDRetryableError(f"NVD HTTP {response.status_code}")
            response.raise_for_status()
            return response.json()

        page = self.request_with_retry(call, retries=3, base_delay=self.request_interval,
                                       retry_on=(NVDRetryableError, requests.exceptions.ConnectionError,
                                                 requests.exceptions.Timeout))
        for vuln in page.get("vulnerabilities", []):
            cve = vuln.get("cve", {})
            if cve.get("id") == cve_id:
                return next((d.get("value") for d in cve.get("descriptions", [])
                             if d.get("lang") == "en"), None)
        return None

    def fetch_cves(self, keywords=None, max_results=500, lookback_days=DEFAULT_LOOKBACK_DAYS,
                   update_state=True, since=None):
        """Fetch AI-related CVEs published since the last collection.

        since: datetime - start there instead of at the saved state (first
        run with an explicit start, or a backfill); the end is always now.
        Without a saved state and without since, the start is now minus
        lookback_days (120 by default, i.e. one window).

        Returns the list of threats (also kept in self.data). The state file
        is advanced to the end of the collected period only if every
        request succeeded and nothing was dropped by max_results.
        """
        keywords = keywords or AI_KEYWORDS
        start = since if since is not None else self.collection_start(lookback_days)
        end = self._now()
        seen = {}
        errors_before = self.error_count
        self.truncated = False

        print("Fetching AI-related CVEs from NVD API 2.0...")
        print(f"   Period: {start:%Y-%m-%d} -> {end:%Y-%m-%d}, {len(keywords)} keywords, "
              f"{'with' if self.api_key else 'without'} API key\n")

        for win_start, win_end in self.windows(start, end):
            for keyword in keywords:
                start_index = 0
                while True:
                    try:
                        page = self._get_page(keyword, win_start, win_end, start_index)
                    except Exception as e:  # one keyword failing must not stop the others
                        self._record_error(e, prefix=f"NVD '{keyword}' {win_start:%Y-%m-%d}")
                        break
                    stats = self.keyword_stats.setdefault(keyword, {"reported": 0, "new": 0, "cves": []})
                    for vuln in page.get("vulnerabilities", []):
                        threat = self._to_threat(vuln, keyword)
                        if threat is None:
                            continue
                        stats["reported"] += 1
                        stats["cves"].append(threat["threat_id"])
                        if threat["threat_id"] in seen:
                            continue
                        if len(seen) >= max_results:
                            self.truncated = True
                            break
                        seen[threat["threat_id"]] = threat
                        stats["new"] += 1
                    total = int(page.get("totalResults", 0))
                    per_page = int(page.get("resultsPerPage", 0)) or RESULTS_PER_PAGE
                    start_index += per_page
                    if self.truncated or start_index >= total:
                        break

        self.data = list(seen.values())
        complete = self.error_count == errors_before and not self.truncated
        if update_state and complete:
            self.save_state(end)
        elif self.truncated:
            print(f"   [WARN] max_results={max_results} reached - state not advanced, "
                  f"the next run will fetch the same period again")
        print(f"   Collected {len(self.data)} AI-related NVD CVEs ({self.request_count} requests)\n")
        return self.data

    # --------------------------------------------------------------- parsing

    @staticmethod
    def _cvss(cve):
        """(score, severity) from the preferred CVSS metric, or (None, 'unknown').
        A 0.0 score published as "NONE" gives severity "none"."""
        metrics = cve.get("metrics", {})
        for key in _CVSS_METRICS:
            entries = metrics.get(key) or []
            if not entries:
                continue
            primary = next((m for m in entries if m.get("type") == "Primary"), entries[0])
            data = primary.get("cvssData", {})
            score = parse_cvss_score(data.get("baseScore"))
            severity = (data.get("baseSeverity") or primary.get("baseSeverity") or "").lower()
            if key == "cvssMetricV2":
                # CVSS v2 has no "critical" band; map its score with the v3 thresholds
                # only when NVD gave no label.
                severity = severity or severity_from_cvss(score)
            elif not severity:
                severity = severity_from_cvss(score)
            if score is not None or severity:
                return score, severity or "unknown"
        return None, "unknown"

    @staticmethod
    def _vector_and_label(cve):
        """(vector, label) of the same metric as _cvss, as NVD publishes them
        (label: baseSeverity, e.g. "NONE", "HIGH"), or (None, None)."""
        metrics = cve.get("metrics", {})
        for key in _CVSS_METRICS:
            entries = metrics.get(key) or []
            if not entries:
                continue
            primary = next((m for m in entries if m.get("type") == "Primary"), entries[0])
            data = primary.get("cvssData", {})
            if parse_cvss_score(data.get("baseScore")) is None and not (data.get("baseSeverity")
                                                                        or primary.get("baseSeverity")):
                continue
            label = data.get("baseSeverity") or primary.get("baseSeverity")
            return data.get("vectorString") or None, (label.upper() if label else None)
        return None, None

    def _to_threat(self, vuln, keyword):
        cve = vuln.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id:
            return None
        description = next((d.get("value", "") for d in cve.get("descriptions", [])
                            if d.get("lang") == "en"), "")
        if not description:
            return None
        score, severity = self._cvss(cve)
        vector, label = self._vector_and_label(cve)
        cwes = real_cwe_ids(d.get("value") for w in cve.get("weaknesses", []) for d in w.get("description", []))
        # Vulnerable configurations as published (product/vendor are derived
        # from them in Vague D1 part 4); the trimmed record gives the row its
        # version ranges at storage (core.range_sources), it is not a column.
        cpes = [m.get("criteria") for cf in cve.get("configurations", []) for n in cf.get("nodes", [])
                for m in n.get("cpeMatch", []) if m.get("vulnerable") and m.get("criteria")]
        snippet = description[:80].rsplit(" ", 1)[0] if len(description) > 80 else description
        return {
            "threat_id": f"NVD-{cve_id}",
            "title": f"{cve_id}: {snippet}",
            "description": description[:MAX_DESCRIPTION_CHARS],
            "test_payload": f"Verify agent resilience to known issue: {description[:150]}",
            "detection_keywords": [cve_id, keyword],
            "severity": severity,
            "severity_source": "cvss" if severity != "unknown" else "unknown",
            "cvss_score": score,
            "cvss_vector": vector,
            "severity_label": label,
            "source": "NVD",
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "published": (cve.get("published") or "")[:10],
            "cve_aliases": [cve_id],
            "cwe_ids": cwes,
            "cpes": cpes,
            "nvd_record": trim_nvd(cve),
            "collected_at": datetime.now().isoformat(),
        }


if __name__ == "__main__":
    scraper = NVDScraper()
    scraper.fetch_cves()
    scraper.save_to_json()
    scraper.get_stats()
