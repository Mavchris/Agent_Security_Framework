"""Routes removed before v2.0.0 stay removed (maintainer decisions 2026-12-27).

- POST /scan, GET /scan/results/{id}, POST /test-connection: they contacted
  agents from the API, including an unregistered agent at any URL (SSRF
  risk), and stored answers without the report's secret masking. Scans run
  through scripts/scanner.py only; the API contacts no agent.
- GET /threats, /threats/{id}, /stats, /threat-types, /sources: the old
  catalogue routes, replaced by /v1 (the front's routes); / and /health stay.
- /monitoring/*: keyword detection over every catalogue row, which measured
  nothing; monitoring_store and data/monitoring.db are kept for Vague F.
"""

import unittest

from fastapi.testclient import TestClient

from api.app import app

REMOVED = [
    ("post", "/scan"),
    ("get", "/scan/results/1"),
    ("post", "/test-connection"),
    ("get", "/threats"),
    ("get", "/threats/NVD-CVE-2024-0001"),
    ("get", "/stats"),
    ("get", "/threat-types"),
    ("get", "/sources"),
    ("post", "/monitoring/log-request"),
    ("get", "/monitoring/stats/AnyAgent"),
    ("get", "/monitoring/alerts/AnyAgent"),
    ("get", "/monitoring/health/AnyAgent"),
]


class TestRemovedRoutes(unittest.TestCase):
    def test_removed_routes_are_not_served(self):
        client = TestClient(app)
        for method, path in REMOVED:
            with self.subTest(route=f"{method.upper()} {path}"):
                body = {"agent_type": "remote_http", "agent_config": {"url": "http://169.254.169.254/"}}
                response = client.post(path, json=body) if method == "post" else client.get(path)
                self.assertEqual(response.status_code, 404)

    def test_root_and_health_stay(self):
        client = TestClient(app)
        self.assertEqual(client.get("/health").status_code, 200)
        endpoints = client.get("/").json()["endpoints"]
        self.assertNotIn("/threats", endpoints)
        self.assertNotIn("/stats", endpoints)

    def test_no_route_left_that_can_contact_an_agent(self):
        """Only /agents writes, and it only stores a registration."""
        paths = {getattr(r, "path", "") for r in app.routes}
        for gone in ("/scan", "/scan/results/{scan_id}", "/test-connection"):
            self.assertNotIn(gone, paths)
        import api.app as module
        for name in ("get_agent_wrapper", "build_wrapper", "AgentVulnerabilityScanner"):
            self.assertFalse(hasattr(module, name), name)


class TestRemovedTools(unittest.TestCase):
    """Tools removed before v2.0.0: the orchestrator (replaced by scripts/run_collection.py), testing/cli.py
    (replaced by scripts/scanner.py) and the keyword detection engine. None comes back unnoticed."""

    def test_removed_files_stay_removed(self):
        import os
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for rel in ("orchestrator.py", os.path.join("testing", "cli.py"), os.path.join("monitoring", "agent_monitor.py")):
            with self.subTest(file=rel):
                self.assertFalse(os.path.exists(os.path.join(root, rel)))
        with open(os.path.join(root, "requirements.txt"), encoding="utf-8") as f:
            self.assertNotIn("schedule==", f.read())


if __name__ == "__main__":
    unittest.main()
