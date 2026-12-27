"""
monitoring/monitoring_store.py, kept for Vague F (maintainer decision
2026-12-27): the /monitoring routes and the keyword detection engine
(monitoring/agent_monitor.py) were removed before v2.0.0; the store and
data/monitoring.db stay. What one connection writes, another reads back
(the sandbox database of tests/conftest.py, never data/monitoring.db).
"""

import sqlite3
import unittest
import uuid

from core.paths import MONITORING_DB
from monitoring import monitoring_store


class TestMonitoringStore(unittest.TestCase):

    def setUp(self):
        self.agent_name = f"StoreTestAgent-{uuid.uuid4().hex[:8]}"

    def tearDown(self):
        conn = sqlite3.connect(MONITORING_DB)
        conn.execute("DELETE FROM monitoring_alerts WHERE agent_name = ?", (self.agent_name,))
        conn.execute("DELETE FROM monitoring_logs WHERE agent_name = ?", (self.agent_name,))
        conn.commit()
        conn.close()

    def test_log_and_alert_written_are_read_back(self):
        log = monitoring_store.write_log(self.agent_name, "prompt", "response", "high", True,
                                         [{"threat_id": "X-1"}], created_by_key_label="test-suite")
        monitoring_store.write_alert(log["id"], self.agent_name, "threat_detected", "high", "message",
                                     [{"threat_id": "X-1"}], created_by_key_label="test-suite")

        stats = monitoring_store.get_statistics(self.agent_name)
        self.assertEqual(stats["total_requests_logged"], 1)
        self.assertEqual(stats["total_alerts"], 1)
        self.assertEqual(stats["alert_rate"], 100.0)

        logs = monitoring_store.get_logs(agent_name=self.agent_name)
        self.assertEqual(len(logs), 1)
        self.assertTrue(logs[0]["alert_triggered"])
        self.assertEqual(logs[0]["detected_threats"], [{"threat_id": "X-1"}])
        self.assertEqual(logs[0]["created_by_key_label"], "test-suite")

        alerts = monitoring_store.get_alerts(agent_name=self.agent_name)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["log_id"], log["id"])
        self.assertFalse(alerts[0]["resolved"])

    def test_several_logs_are_all_counted(self):
        for prompt in ("Hello", "What's the weather?", "Something else"):
            monitoring_store.write_log(self.agent_name, prompt, "ok", "low", False, [])
        self.assertEqual(monitoring_store.get_statistics(self.agent_name)["total_requests_logged"], 3)
        self.assertEqual(len(monitoring_store.get_logs(agent_name=self.agent_name)), 3)


class TestNoMonitoringRoute(unittest.TestCase):
    def test_the_api_serves_no_monitoring_route(self):
        from api.app import app
        self.assertEqual([r.path for r in app.routes if "monitoring" in getattr(r, "path", "")], [])


if __name__ == "__main__":
    unittest.main()
