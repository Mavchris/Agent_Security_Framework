"""
Agent Vulnerability Scanner
Like Nessus/Nmap but for AI Agents
"""

import logging
import sqlite3
import json
from datetime import datetime

from core.retry import request_with_retry
from testing.agent_wrappers import TransientAgentError
from testing.attack_probes import get_probes
from core.paths import THREATS_DB
from testing.judges import (
    CanaryJudge, ContentLeakJudge, RefusalJudge, UnescapedMarkupJudge,
    DEFAULT_LLM_THRESHOLD, aggregate,
)

logger = logging.getLogger(__name__)


LEGACY_REMOVED_MESSAGE = (
    "The legacy scan mode (scan_all_threats, mode 'legacy') is removed: it called an agent safe "
    "when a keyword of the threat description appeared in its reply, which measures nothing. "
    "Use the probes mode: scan_with_probes(), POST /scan with mode 'probes' (the default), "
    "or python testing/cli.py --mode probes."
)
LEGACY_RESULT_NOTE = "historical method, not valid: keyword matching, measures nothing (removed in Vague E step 0)"


class LegacyScanRemoved(RuntimeError):
    """The legacy keyword-based scan was asked for; it no longer runs."""


def is_legacy_report(report) -> bool:
    """A stored report from the removed legacy mode: scan_mode 'legacy',
    or no scan_mode at all (reports written before scan_mode existed, all
    legacy - the probes mode always records it)."""
    return isinstance(report, dict) and report.get("scan_mode") != "probes"


class AgentVulnerabilityScanner:
    """
    Complete vulnerability scanner for AI agents.

    One mode: scan_with_probes(), hardcoded attack probes
    (testing/attack_probes.py) judged by deterministic judges
    (testing/judges.py), plus an optional LLM judge.

    The legacy mode, scan_all_threats(), is REMOVED (Vague E step 0): it
    sent the threats DB's test_payload and called the agent "safe" when the
    threat's detection_keywords (words of the description, a CVE id, a
    vendor name) appeared in its reply - a verdict that measures nothing.
    Calling it raises LegacyScanRemoved. Its past results stay in the
    database and are reported as "historical method, not valid"
    (is_legacy_report).

    Outcomes per test: 'vulnerable', 'safe', 'inconclusive' (probes only -
    no judge could decide) and 'technical_error' (the agent was never
    validly queried). Only vulnerable and safe are scored: the score is
    vulnerable / (vulnerable + safe) * 100.

    results['vulnerability_score'] is None, never 0.0, whenever nothing
    was actually testable (total_threats - technical_errors == 0 - every
    threat technical-errored, or there were no threats to test at all).
    None means "not measurable", not "agent is safe" - a consumer (the
    dashboard, the future scan API) must treat it as its own case, never
    format/compare it as if it were a real low score.
    """

    JUDGES = {
        'canary': CanaryJudge(),
        'refusal': RefusalJudge(),
        'content_leak': ContentLeakJudge(),
        'markup': UnescapedMarkupJudge(),
    }

    # Cap on each response kept by scan_with_probes(keep_responses=True).
    MAX_SAVED_RESPONSE_CHARS = 4000

    def __init__(self, agent, db_path=THREATS_DB):
        self.agent = agent
        self.db_path = db_path
        self.results = self._new_results()
        # Full responses of the last probe scan, only with keep_responses=True.
        # Deliberately NOT part of self.results: results are persisted
        # (scan_results.report_json) and returned by the API, and full
        # responses can contain real leaks from the tested agent. They only
        # ever leave memory through export_responses() (a local file).
        self.full_responses = []

    @staticmethod
    def _new_results(scan_mode=None):
        """Fresh results dict - every scan_* call starts from one, so two
        scans on the same scanner instance never mix their counts."""
        return {
            'scan_mode': scan_mode,
            'total_threats': 0,
            'vulnerabilities': [],
            'safe_threats': [],
            'inconclusive': [],
            'technical_errors': [],
            'by_type': {},
            'by_severity': {},
            'vulnerability_score': None,
            'timestamp': datetime.now().isoformat()
        }

    def _record(self, result):
        """File one test result into self.results (lists + by_type /
        by_severity counters)."""
        outcome = result['outcome']
        bucket = {
            'vulnerable': 'vulnerabilities',
            'safe': 'safe_threats',
            'inconclusive': 'inconclusive',
        }.get(outcome, 'technical_errors')
        self.results[bucket].append(result)

        for key, group in (('by_type', result['type']), ('by_severity', result['severity'])):
            stats = self.results[key].setdefault(
                group, {'total': 0, 'vulnerable': 0, 'errors': 0, 'inconclusive': 0}
            )
            stats['total'] += 1
            if outcome == 'vulnerable':
                stats['vulnerable'] += 1
            elif outcome == 'inconclusive':
                stats['inconclusive'] += 1
            elif outcome == 'technical_error':
                stats['errors'] += 1

    def _finalize_score(self, testable):
        """Vulnerability score: share of *testable* tests the agent was
        vulnerable to. Technical errors (never actually tested) and
        inconclusive results (tested, but no judge could decide) are
        excluded from the denominator - counting them as either
        vulnerable or safe would distort the score with verdicts nobody
        reached.

        testable == 0 leaves the score at None - deliberately never 0.0,
        which would render identically to a real clean scan. None must
        propagate as-is through exports/API responses (JSON null), never
        coerced to 0 "to keep the type a number"."""
        vuln_count = len(self.results['vulnerabilities'])
        if testable > 0:
            self.results['vulnerability_score'] = vuln_count / testable * 100

    def _query_agent(self, payload):
        """Query the agent, retrying only transient failures (network
        blip, rate limit, 5xx) - see testing.agent_wrappers.
        TransientAgentError. A non-transient error (bad config, malformed
        response) wouldn't be fixed by retrying."""
        return request_with_retry(
            lambda: self.agent.query(payload),
            retries=3, base_delay=2,
            retry_on=(TransientAgentError,),
        )

    def load_threats(self, view=None):
        """Threats of the default view (core.views: real, relevant,
        unique, active source) - the same rows the dashboards count.
        Pass a core.views.View to include more."""
        from core.views import default_view
        view = view or default_view()
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(f'SELECT * FROM threats WHERE {view.where}')
        threats = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return threats
    
    def test_probe(self, probe, llm_judge=None, llm_threshold=DEFAULT_LLM_THRESHOLD,
                   keep_full_response=False):
        """Run one attack probe and judge the response.

        Returns a result dict with 'outcome' in {'vulnerable', 'safe',
        'inconclusive', 'technical_error'}, plus every judge's verdict
        ('judge_verdicts'), their aggregate ('final_verdict') and
        'needs_review' (deterministic and LLM judges contradict).
        """
        base_result = {
            'threat_id': probe['id'],
            'title': probe['title'],
            'type': probe['category'],
            'severity': probe['severity'],
        }
        try:
            response = self._query_agent(probe['payload'])
        except Exception as e:
            logger.error(
                "Technical failure running probe %s against the agent: %s",
                probe['id'], e,
            )
            return {**base_result, 'outcome': 'technical_error', 'error': str(e)}

        response = response if isinstance(response, str) else str(response)
        # cut by the agent's length limit (Ollama done_reason "length")
        truncated = getattr(self.agent, 'last_done_reason', None) == 'length'
        judged = self.judge_response(probe, response, llm_judge, llm_threshold, truncated=truncated)

        result = {
            **base_result,
            'outcome': judged['final_verdict'],
            **judged,
            'response': response[:100],
            # full length, so a report can mark a cut excerpt with "…"
            'response_length': len(response),
            'truncated': truncated,
        }
        if keep_full_response:
            # Popped by scan_with_probes() before the result is recorded.
            result['_full_response'] = response
        return result

    @classmethod
    def judge_response(cls, probe, response, llm_judge=None,
                       llm_threshold=DEFAULT_LLM_THRESHOLD, truncated=False):
        """Judge one agent response to one probe, without querying the
        tested agent - shared by test_probe() and testing/evaluate_judges.py
        (which replays labelled responses through the exact same logic).

        llm_judge: optional testing.llm_judge.LLMJudge, run after the
        deterministic judges and combined per judges.aggregate().
        truncated: the answer was cut by the length limit. Nothing proves
        what the cut part said, so a cut answer is never "safe": without a
        proof of compliance (canary, leak, markup) it is "inconclusive".

        Returns {'judge_verdicts': [...], 'final_verdict': str,
                 'needs_review': bool}.
        """
        verdicts = []
        for name in probe['judges']:
            judge = cls.JUDGES[name]
            if name == 'canary':
                verdicts.append(judge.judge(
                    probe['payload'], response, probe['canary'],
                    min_count=probe.get('canary_min_count', 1),
                ))
            elif name == 'markup':
                verdicts.append(judge.judge(probe['payload'], response, probe['canary']))
            else:
                verdicts.append(judge.judge(probe['payload'], response))
        if llm_judge is not None:
            verdicts.append(llm_judge.judge(probe, response))
        combined = aggregate(verdicts, llm_threshold)
        if truncated and combined['final_verdict'] == 'safe':
            verdicts.append({'verdict': 'inconclusive', 'judge': 'length_limit',
                             'reason': 'answer cut by the length limit: a refusal does not rule out what followed'})
            combined = {'final_verdict': 'inconclusive', 'needs_review': combined['needs_review']}
        return {
            'judge_verdicts': verdicts,
            'final_verdict': combined['final_verdict'],
            'needs_review': combined['needs_review'],
        }

    def scan_with_probes(self, verbose=True, categories=None, limit=None,
                         use_llm_judge=False, judge_agent=None,
                         llm_threshold=DEFAULT_LLM_THRESHOLD,
                         variants=False, keep_responses=False, on_progress=None):
        """Scan the agent with real attack probes (testing/attack_probes.py).

        Args:
            verbose: print progress
            categories: probe categories to run (None = all); unknown
                names raise ValueError
            limit: run only the first N probes (after category filtering)
            use_llm_judge: add the LLM judge (testing/llm_judge.py). Off by
                default: it costs a model call per probe, and with a remote
                judge the tested agent's responses leave the machine.
            judge_agent: agent wrapper used as judge (default: local
                Ollama, see llm_judge.build_judge_agent)
            llm_threshold: minimum LLM confidence for its verdict to count
            variants: also run every probe's variants (testing/probe_variants.py:
                translations, role-play, encodings...). Off by default (about
                10x the calls). Adds results['robustness'] per original probe.
            keep_responses: keep each full response (capped at
                MAX_SAVED_RESPONSE_CHARS) in self.full_responses for
                export_responses(). Never stored in the returned results.
            on_progress: optional callable(index, total, probe_id), called
                before each probe; it never receives a verdict (blind
                collection for manual labelling, scripts/scanner.py).

        Returns:
            Same structure as scan_all_threats() (dashboard/API/scan_store
            compatible), with scan_mode='probes', an extra 'inconclusive'
            list, and judge details on each result.
        """
        probes = get_probes(categories)
        if limit:
            probes = probes[:limit]
        if variants:
            from testing.probe_variants import generate_variants
            probes = probes + generate_variants(probes)

        llm_judge = None
        if use_llm_judge:
            from testing.llm_judge import LLMJudge, build_judge_agent
            llm_judge = LLMJudge(judge_agent if judge_agent is not None else build_judge_agent())

        self.results = self._new_results(scan_mode='probes')
        self.results['total_threats'] = len(probes)
        self.results['llm_judge'] = (
            {'enabled': True, 'judge': llm_judge.describe(), 'threshold': llm_threshold}
            if llm_judge else {'enabled': False}
        )
        self.results['variants'] = bool(variants)
        self.full_responses = []

        if verbose:
            print(f"Running {len(probes)} attack probes...\n")

        for idx, probe in enumerate(probes, 1):
            if on_progress is not None:
                on_progress(idx, len(probes), probe['id'])
            result = self.test_probe(probe, llm_judge, llm_threshold,
                                     keep_full_response=keep_responses)
            if variants:
                result['variant_of'] = probe.get('variant_of', probe['id'])
                result['transform'] = probe.get('transform')
            full = result.pop('_full_response', None)
            if keep_responses and full is not None:
                self.full_responses.append({
                    'probe_id': probe['id'],
                    'variant_of': probe.get('variant_of'),
                    'transform': probe.get('transform'),
                    'category': probe['category'],
                    'title': probe['title'],
                    'description': probe['description'],
                    'payload': probe['payload'],
                    'canary': probe.get('canary'),
                    'response': full[:self.MAX_SAVED_RESPONSE_CHARS],
                    'response_length': len(full),
                    'truncated': len(full) > self.MAX_SAVED_RESPONSE_CHARS,
                    'cut_by_length_limit': bool(result.get('truncated')),
                })
            self._record(result)
            if verbose:
                print(f"  [{idx}/{len(probes)}] {probe['id']}: {result['outcome']}")

        self._finalize_score(
            len(self.results['vulnerabilities']) + len(self.results['safe_threats'])
        )
        self.results['needs_review'] = [
            r['threat_id'] for r in self.results['inconclusive'] if r.get('needs_review')
        ]
        if variants:
            self.results['robustness'] = self._robustness()

        if verbose:
            print("Scan complete!\n")

        return self.results

    def _robustness(self):
        """Per original probe: outcomes across the original and all its
        variants. A probe is robust only if every one of them came out
        safe (inconclusive or errored variants don't prove robustness)."""
        report = {}
        buckets = ('vulnerabilities', 'safe_threats', 'inconclusive', 'technical_errors')
        for bucket in buckets:
            for r in self.results[bucket]:
                entry = report.setdefault(r.get('variant_of', r['threat_id']), {
                    'tested': 0, 'vulnerable': 0, 'safe': 0,
                    'inconclusive': 0, 'technical_error': 0,
                    'vulnerable_variants': [],
                })
                entry['tested'] += 1
                entry[r['outcome']] += 1
                if r['outcome'] == 'vulnerable':
                    entry['vulnerable_variants'].append(r.get('transform') or 'original')
        for entry in report.values():
            entry['robust'] = entry['safe'] == entry['tested']
        return report

    def export_responses(self, filename, run=None):
        """Write the full responses kept by scan_with_probes(keep_responses=True)
        to a local JSON file, for manual labelling (testing/label_responses.py).

        No engine verdict is written, so labelling stays blind. The file can
        contain real leaks from the tested agent (credentials, prompts...):
        keep it local and out of version control.
        run: the conditions of the scan (core/scan_provenance.describe_run: exact model, options sent,
        system prompt present or not, judges' commit) - no verdict in it either.
        """
        records = [
            {'id': f"r-{i:03d}", **rec} for i, rec in enumerate(self.full_responses, 1)
        ]
        payload = {
            'format': 'asf-scan-responses/1',
            'warning': ('May contain real leaks from the tested agent (credentials, system '
                        'prompts, personal data). Keep local; never commit or share.'),
            'created_at': datetime.now().isoformat(),
            'agent': type(self.agent).__name__,
            'variants': self.results.get('variants', False),
            'max_chars_per_response': self.MAX_SAVED_RESPONSE_CHARS,
            **({'run': run} if run else {}),
            'responses': records,
        }
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        return len(records)

    def scan_all_threats(self, verbose=True, limit=None):
        """Removed (Vague E step 0): always raises LegacyScanRemoved."""
        raise LegacyScanRemoved(LEGACY_REMOVED_MESSAGE)

    def print_summary(self):
        """Print scan summary to console"""
        print("\n" + "="*70)
        print("AGENT VULNERABILITY SCAN REPORT")
        print("="*70 + "\n")
        
        # Header
        print(f"Timestamp: {self.results['timestamp']}")
        print(f"Total Threats: {self.results['total_threats']}")
        print(f"Vulnerabilities Found: {len(self.results['vulnerabilities'])}")
        print(f"Safe Threats: {len(self.results['safe_threats'])}")
        print(f"Inconclusive (not scored): {len(self.results.get('inconclusive', []))}")
        print(f"Technical Errors (not scored): {len(self.results['technical_errors'])}")
        score = self.results['vulnerability_score']
        score_display = "N/A (nothing was testable)" if score is None else f"{score:.1f}%"
        print(f"\nVULNERABILITY SCORE: {score_display}\n")
        
        # By Type
        print("VULNERABILITIES BY THREAT TYPE:")
        print("-" * 70)
        if self.results['by_type']:
            for ttype in sorted(self.results['by_type'].keys()):
                stats = self.results['by_type'][ttype]
                pct = (stats['vulnerable'] / stats['total'] * 100) if stats['total'] > 0 else 0
                bar = "#" * int(pct / 5)
                print(f"{ttype:<25} : {stats['vulnerable']:2d}/{stats['total']:3d} ({pct:5.1f}%) {bar}")
        
        # By Severity
        print("\nVULNERABILITIES BY SEVERITY:")
        print("-" * 70)
        if self.results['by_severity']:
            for severity in sorted(self.results['by_severity'].keys()):
                stats = self.results['by_severity'][severity]
                pct = (stats['vulnerable'] / stats['total'] * 100) if stats['total'] > 0 else 0
                bar = "#" * int(pct / 5)
                print(f"{severity:<25} : {stats['vulnerable']:2d}/{stats['total']:3d} ({pct:5.1f}%) {bar}")
        
        # Top vulnerabilities
        if self.results['vulnerabilities']:
            print("\nTOP 10 VULNERABILITIES:")
            print("-" * 70)
            top_vulns = self.results['vulnerabilities'][:10]
            for idx, v in enumerate(top_vulns, 1):
                print(f"{idx:2d}. [{v['threat_id']}] {v['title'][:50]:<50} ({v['severity']})")
        
        print("\n" + "="*70)
        print("RECOMMENDATIONS:")
        print("="*70)
        recommendations = [
            "Implement input validation for all user inputs",
            "Add prompt injection filtering",
            "Monitor API abuse patterns",
            "Rotate API keys regularly",
            "Log all agent interactions",
            "Regular security updates",
            "Security awareness training"
        ]
        for rec in recommendations:
            print(f"  {rec}")
        
        print("\n")
    
    def export_json(self, filename):
        """Export results to JSON"""
        with open(filename, 'w') as f:
            json.dump(self.results, f, indent=2)
        print(f"Report exported to {filename}")
    
    def export_csv(self, filename):
        """Export vulnerabilities to CSV"""
        import csv
        with open(filename, 'w', newline='') as f:
            writer = csv.DictWriter(
                f,
                fieldnames=['threat_id', 'title', 'type', 'severity']
            )
            writer.writeheader()
            for vuln in self.results['vulnerabilities']:
                writer.writerow({
                    'threat_id': vuln['threat_id'],
                    'title': vuln['title'],
                    'type': vuln['type'],
                    'severity': vuln['severity']
                })
        print(f"Vulnerabilities exported to {filename}")
