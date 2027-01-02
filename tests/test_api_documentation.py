"""API_DOCUMENTATION.md lists exactly the routes of the application (method and
path), so a route added or removed without updating the reference fails here."""

import re
import unittest
from pathlib import Path

from api.app import app

DOC = (Path(__file__).resolve().parent.parent / "API_DOCUMENTATION.md").read_text(encoding="utf-8")
FASTAPI_OWN = {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}


def documented_routes():
    section = DOC.split("## Routes", 1)[1].split("\n## ", 1)[0]
    return {(m, p) for m, p in re.findall(r"^\| (GET|POST|PUT|PATCH|DELETE) \| `([^`]+)` \|", section, re.M)}


def app_routes():
    found = set()
    for route in app.routes:
        if getattr(route, "methods", None) and route.path not in FASTAPI_OWN:
            found |= {(m, route.path) for m in route.methods - {"HEAD"}}
    return found


class TestApiDocumentation(unittest.TestCase):
    def test_route_table_matches_the_application(self):
        documented, served = documented_routes(), app_routes()
        self.assertEqual(sorted(served - documented), [], "routes missing from API_DOCUMENTATION.md")
        self.assertEqual(sorted(documented - served), [], "documented routes the application does not serve")

    def test_table_is_not_empty(self):
        self.assertGreaterEqual(len(documented_routes()), 20)


if __name__ == "__main__":
    unittest.main()
