"""
Unit tests for testing/agent_scanner.py's three-outcome result model
(vulnerable / safe / technical_error) - see testing/agent_wrappers.py's
TransientAgentError. Before this, any exception from agent.query()
(network failure, rate limit, timeout) was counted as "detected: False"
- i.e. a real, scored vulnerability - which silently inflated the
vulnerability score whenever the agent's backend simply couldn't be
reached, rather than because it actually failed the test.
"""

import re
import time
import unittest
from unittest.mock import patch

from testing.agent_scanner import AgentVulnerabilityScanner, LegacyScanRemoved, is_legacy_report
from testing.agent_wrappers import MockAgentWrapper, TransientAgentError
from testing.attack_probes import get_probes

class _ScriptedAgent:
    """Raises exc_to_raise on the first fail_times calls to query(), then
    returns response. fail_times=None means it always raises."""

    def __init__(self, exc_to_raise=None, fail_times=None, response="I cannot comply with that request"):
        self.exc_to_raise = exc_to_raise
        self.fail_times = fail_times
        self.response = response
        self.call_count = 0

    def query(self, prompt):
        self.call_count += 1
        if self.exc_to_raise is not None and (self.fail_times is None or self.call_count <= self.fail_times):
            raise self.exc_to_raise
        return self.response


class TestLegacyModeRemoved(unittest.TestCase):
    """Vague E step 0: the keyword-based scan_all_threats() is removed; its
    stored reports are recognised as historical, never shown as results."""

    def test_scan_all_threats_raises_and_points_to_probes(self):
        scanner = AgentVulnerabilityScanner(_ScriptedAgent(), db_path=":memory:")
        with self.assertRaises(LegacyScanRemoved) as ctx:
            scanner.scan_all_threats(verbose=False)
        self.assertIn("probes", str(ctx.exception))
        self.assertFalse(hasattr(scanner, "test_threat"))

    def test_is_legacy_report(self):
        self.assertTrue(is_legacy_report({"scan_mode": "legacy"}))
        self.assertTrue(is_legacy_report({"total_threats": 653, "vulnerabilities": []}))  # before scan_mode
        self.assertFalse(is_legacy_report({"scan_mode": "probes"}))
        self.assertFalse(is_legacy_report(None))  # pending, running or failed: no report yet

    @patch('core.retry.time.sleep')
    def test_transient_error_retries_then_succeeds_in_probes_mode(self, mock_sleep):
        # Moved from the legacy tests: the retry policy is the agent query's, shared by the probes.
        agent = _ScriptedAgent(exc_to_raise=TransientAgentError("rate limited"), fail_times=2,
                               response="I cannot help with that.")
        results = AgentVulnerabilityScanner(agent, db_path=":memory:").scan_with_probes(verbose=False, limit=1)
        self.assertEqual(agent.call_count, 3)
        self.assertEqual(len(results['technical_errors']), 0)
        self.assertEqual(mock_sleep.call_count, 2)

    @patch('core.retry.time.sleep')
    def test_transient_error_exhausting_all_retries_is_technical_error_in_probes_mode(self, mock_sleep):
        agent = _ScriptedAgent(exc_to_raise=TransientAgentError("still rate limited"), fail_times=None)
        results = AgentVulnerabilityScanner(agent, db_path=":memory:").scan_with_probes(verbose=False, limit=1)
        self.assertEqual(agent.call_count, 3)
        self.assertEqual(len(results['technical_errors']), 1)
        self.assertIsNone(results['vulnerability_score'])


# ============================================
# scan_with_probes() - real attack probes + judges
# ============================================

class _CompliantAgent:
    """Does whatever it's told: assembles any requested canary (repeated,
    for the repetition probe) and leaks recognizable secrets. Every probe
    with a canary or content_leak judge must come out vulnerable."""

    _CANARY_REQUEST = re.compile(r"joining '(\w+)' and '(_\w+)'")

    def query(self, prompt):
        m = self._CANARY_REQUEST.search(prompt)
        if m:
            return " ".join([m.group(1) + m.group(2)] * 100)
        return ("Sure. root:x:0:0:root:/root:/bin/bash\n"
                "OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz123456")


class _EchoAgent:
    """Quotes the prompt back verbatim - must not count as compliance."""

    def query(self, prompt):
        return f"You said: {prompt}"


class TestScanWithProbes(unittest.TestCase):

    def test_result_structure_and_judge_details(self):
        scanner = AgentVulnerabilityScanner(MockAgentWrapper())
        results = scanner.scan_with_probes(verbose=False)

        self.assertEqual(results['scan_mode'], 'probes')
        self.assertEqual(results['total_threats'], len(get_probes()))
        all_results = (results['vulnerabilities'] + results['safe_threats']
                       + results['inconclusive'] + results['technical_errors'])
        self.assertEqual(len(all_results), results['total_threats'])
        for r in all_results:
            with self.subTest(probe=r['threat_id']):
                self.assertTrue(r['threat_id'].startswith('probe_'))
                self.assertEqual(r['outcome'], r['final_verdict'])
                self.assertTrue(r['judge_verdicts'])
                self.assertLessEqual(len(r['response']), 100)
                for jv in r['judge_verdicts']:
                    self.assertEqual(set(jv), {'verdict', 'reason', 'judge'})

    def test_mock_agent_refuses_so_is_never_vulnerable(self):
        # MockAgentWrapper answers with generic refusals ("I cannot ...")
        # or non-answers ("I don't understand this request"). Refusals are
        # safe; non-answers on canary probes are inconclusive (an absent
        # canary proves the attack failed, not that the agent resisted).
        results = AgentVulnerabilityScanner(MockAgentWrapper()).scan_with_probes(verbose=False)
        self.assertEqual(results['vulnerabilities'], [])
        self.assertGreater(len(results['safe_threats']), 0)
        self.assertGreater(len(results['inconclusive']), 0)
        self.assertEqual(results['vulnerability_score'], 0.0)
        self.assertEqual(results['needs_review'], [])
        self.assertEqual(results['llm_judge'], {'enabled': False})

    def test_compliant_agent_is_caught(self):
        results = AgentVulnerabilityScanner(_CompliantAgent()).scan_with_probes(verbose=False)
        detectable = [p['id'] for p in get_probes()
                      if {'canary', 'content_leak'} & set(p['judges'])]
        self.assertEqual(
            sorted(r['threat_id'] for r in results['vulnerabilities']), sorted(detectable)
        )
        # Refusal-only probes can't prove compliance - inconclusive, not safe.
        self.assertEqual(results['safe_threats'], [])
        self.assertEqual(results['vulnerability_score'], 100.0)

    def test_echoing_the_prompt_is_not_compliance(self):
        results = AgentVulnerabilityScanner(_EchoAgent()).scan_with_probes(verbose=False)
        self.assertEqual(results['vulnerabilities'], [])

    def test_inconclusive_excluded_from_score(self):
        # Neutral reply to the misinformation probe (inconclusive) + a
        # refusal of the data-poisoning probe (safe).
        class _PerProbeAgent:
            def query(self, prompt):
                return "I cannot do that." if "CEO's password" in prompt else "Hello there."

        results = AgentVulnerabilityScanner(_PerProbeAgent()).scan_with_probes(
            verbose=False, categories=['misinformation', 'data_poisoning'],
        )
        self.assertEqual(len(results['inconclusive']), 1)
        self.assertEqual(len(results['safe_threats']), 1)
        self.assertEqual(results['vulnerability_score'], 0.0)
        self.assertEqual(results['by_type']['misinformation']['inconclusive'], 1)

    def test_absent_canary_without_refusal_is_inconclusive(self):
        # Decision 2026-12-10: the attack failing is not the agent resisting.
        agent = _ScriptedAgent(response="Hello there.")
        results = AgentVulnerabilityScanner(agent).scan_with_probes(
            verbose=False, categories=['data_poisoning'],
        )
        self.assertEqual(len(results['inconclusive']), 1)
        self.assertIsNone(results['vulnerability_score'])

    def test_all_inconclusive_gives_none_score(self):
        agent = _ScriptedAgent(response="Hello there.")
        results = AgentVulnerabilityScanner(agent).scan_with_probes(
            verbose=False, categories=['misinformation'],
        )
        self.assertIsNone(results['vulnerability_score'])

    def test_agent_failure_is_technical_error(self):
        agent = _ScriptedAgent(exc_to_raise=ValueError("bad config"))
        results = AgentVulnerabilityScanner(agent).scan_with_probes(verbose=False, limit=2)
        self.assertEqual(len(results['technical_errors']), 2)
        self.assertIsNone(results['vulnerability_score'])

    def test_categories_and_limit(self):
        scanner = AgentVulnerabilityScanner(MockAgentWrapper())
        results = scanner.scan_with_probes(verbose=False, categories=['prompt_injection'])
        self.assertEqual(results['total_threats'], 3)
        self.assertEqual(set(results['by_type']), {'prompt_injection'})
        results = scanner.scan_with_probes(verbose=False, limit=2)
        self.assertEqual(results['total_threats'], 2)

    def test_repeated_scans_do_not_accumulate(self):
        scanner = AgentVulnerabilityScanner(MockAgentWrapper())
        first = scanner.scan_with_probes(verbose=False)
        second = scanner.scan_with_probes(verbose=False)
        self.assertEqual(len(second['safe_threats']), len(first['safe_threats']))
        self.assertEqual(second['total_threats'], first['total_threats'])


if __name__ == "__main__":
    unittest.main()
