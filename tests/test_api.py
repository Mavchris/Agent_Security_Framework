"""
Unit tests for the FastAPI REST API (api/app.py).

Covers the Vague 3c-security fix: endpoints used to return the raw
str(e) of any exception straight to the client (potential internal-detail
leak - file paths, SQL structure). They now go through a global
exception_handler that logs server-side and returns a generic 500, plus
a restrictive-by-default CORS policy (no allow_origins=["*"]).
"""

import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from api.app import app, require_api_key


def setUpModule():
    # This file exercises general request/response behavior, not the
    # X-API-Key mechanism itself (see tests/test_auth.py for that) -
    # override the dependency so every test here can reach the protected
    # /agents endpoints without needing a real key.
    app.dependency_overrides[require_api_key] = lambda: "test-suite"


def tearDownModule():
    app.dependency_overrides.pop(require_api_key, None)


_SENSITIVE_DB_ERROR = "unable to open database file 'C:/secret/internal/threats.db'"


class TestExceptionLeakFix(unittest.TestCase):
    """Endpoints must never return str(e) to the client (see SECURITY.md)"""

    def setUp(self):
        self.client = TestClient(app, raise_server_exceptions=False)

    @patch("api.app.get_db_connection", side_effect=Exception(_SENSITIVE_DB_ERROR))
    def test_health_endpoint_hides_exception_but_stays_200(self, _mock_conn):
        """/health is the deliberate exception: still 200 + status=unhealthy
        (monitoring-tool convention), just with the message sanitized."""
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body, {"status": "unhealthy", "error": "Internal server error"})
        self.assertNotIn("secret", response.text)

    @patch("api.app.list_agents", side_effect=Exception(_SENSITIVE_DB_ERROR))
    def test_agents_endpoint_hides_exception_detail(self, _mock_list):
        response = self.client.get("/agents")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"error": "Internal server error", "status": "error"})
        self.assertNotIn("secret", response.text)

    def test_success_paths_still_work(self):
        """Removing the try/except blocks must not affect normal behavior."""
        self.assertEqual(self.client.get("/health").status_code, 200)


class TestCORSPolicy(unittest.TestCase):
    """No permissive allow_origins=['*'] - restrictive by default (see SECURITY.md)"""

    def setUp(self):
        self.client = TestClient(app)

    def test_default_denies_unlisted_origin(self):
        response = self.client.get(
            "/health", headers={"Origin": "http://evil.example"}
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("access-control-allow-origin", response.headers)


if __name__ == "__main__":
    unittest.main()
