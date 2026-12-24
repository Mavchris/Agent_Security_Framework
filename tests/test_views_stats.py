"""Vague D1 part 5, step 1: default view (core.views), figures (core.stats),
the audit script, the read-only /v1 routes and the collection journal.
Temporary database, no network."""

import json
import os
import re
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from core import collection_log, paths, stats
from core.views import INCLUSIONS, default_view, exclusion_reasons, view_from_params
from pipeline.process import create_database

ROOT = Path(__file__).resolve().parent.parent

# threat_id, source, item_type, ai_relevant, is_synthetic, duplicate_of (threat_id), record_flags,
# weakness, ai, asi, product, severity, severity_source, kev, published_at, precision
ROWS = [
    ("NVD-CVE-2026-0001", "NVD", "vulnerability", 1, 0, None, None, "authz", "not_ai_specific", "not_applicable",
     "OpenClaw", "high", "cvss", "2026-01-05", "2026-01-15", "day"),
    ("NVD-CVE-2026-0002", "NVD", "vulnerability", 1, 0, None, '["relevance_review"]', "injection_code", "LLM01",
     "ASI01", "openclaw", "critical", "cvss_computed", None, "2026-02-01", "day"),
    ("GHSA-aaaa-bbbb-cccc", "GHSA", "vulnerability", 1, 0, None, None, "other", "LLM06", "ASI02", "vllm",
     "medium", "vendor", None, "2025", "year"),
    ("ATLAS-AML.T0051", "MITRE ATLAS", "technique", 1, 0, None, None, "not_applicable", "LLM01", "not_applicable",
     None, "unknown", "not_applicable", None, None, None),
    # excluded by default, one reason each
    ("CENSYS-1", "Censys", "placeholder", 1, 1, None, None, None, None, None, None, "high", "manual", None, None, None),
    ("EUVD-2026-1", "EUVD", "vulnerability", 1, 0, "NVD-CVE-2026-0001", None, "authz", "not_ai_specific",
     "not_applicable", "openclaw", "high", "cvss", None, "2026-01-15", "day"),
    ("NVD-CVE-2026-0003", "NVD", "vulnerability", 0, 0, None, None, "xss", "not_ai_specific", "not_applicable",
     "wordpress", "low", "cvss", None, "2026-03-01", "day"),
    ("MITRE-T1059", "MITRE ATT&CK", "technique", 1, 0, None, '["source_disabled"]', "not_applicable", "unknown",
     "not_applicable", None, "unknown", "not_applicable", None, None, None),
    # advisory_status 'rejected' (set below): rejected at its source, kept, left out (Vague E step 2)
    ("NVD-CVE-2026-0004", "NVD", "vulnerability", 1, 0, None, None, "xss", "not_ai_specific", "not_applicable",
     "openclaw", "low", "cvss", None, "2026-03-02", "day"),
]
EXCLUDED_BY = {"include_synthetic": "CENSYS-1", "include_duplicates": "EUVD-2026-1",
               "include_non_relevant": "NVD-CVE-2026-0003", "include_disabled_sources": "MITRE-T1059",
               "include_withdrawn": "NVD-CVE-2026-0004"}


def build_db(path):
    create_database(path)
    conn = sqlite3.connect(path)
    for r in ROWS:
        conn.execute("INSERT INTO threats (threat_id, source, item_type, ai_relevant, is_synthetic, record_flags, "
                     "weakness_class, ai_category, asi_category, product, severity, severity_source, kev_date_added, "
                     "published_at, published_precision, title, description, weakness_confidence, ai_confidence, "
                     "asi_confidence, product_source) "
                     "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (r[0], r[1], r[2], r[3], r[4], r[6], r[7], r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15],
                      f"{r[0]}: title", "100% match_term here" if r[0].endswith("0002") else "text",
                      "high", "low" if r[8] == "not_ai_specific" else "medium", "high",
                      "package" if r[10] else None))
    for r in ROWS:
        if r[5]:
            conn.execute("UPDATE threats SET duplicate_of = (SELECT id FROM threats WHERE threat_id = ?) "
                         "WHERE threat_id = ?", (r[5], r[0]))
    conn.execute("UPDATE threats SET advisory_status = 'published'")
    conn.execute("UPDATE threats SET advisory_status = 'rejected' WHERE threat_id = 'NVD-CVE-2026-0004'")
    conn.commit()
    conn.close()


class _DB(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        build_db(self.db)
        self.conn = stats.connect_ro(self.db)

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.tmp)


class TestDefaultView(_DB):
    def ids(self, view):
        return {r[0] for r in self.conn.execute(f"SELECT threat_id FROM threats WHERE {view.where}")}

    def test_default_view_excludes_each_category(self):
        shown = self.ids(default_view())
        self.assertEqual(shown, {"NVD-CVE-2026-0001", "NVD-CVE-2026-0002", "GHSA-aaaa-bbbb-cccc", "ATLAS-AML.T0051"})
        for inclusion, tid in EXCLUDED_BY.items():
            self.assertNotIn(tid, shown)
            self.assertEqual(self.ids(default_view(**{inclusion: True})) - shown, {tid}, inclusion)

    def test_total_equals_an_independent_count(self):
        independent = self.conn.execute(
            "SELECT COUNT(*) FROM threats WHERE COALESCE(is_synthetic,0)=0 AND ai_relevant=1 AND duplicate_of IS NULL "
            "AND source != 'MITRE ATT&CK' AND COALESCE(record_flags,'') NOT LIKE '%source_disabled%' "
            "AND COALESCE(advisory_status,'') NOT IN ('rejected','withdrawn')").fetchone()[0]
        self.assertEqual(stats.total(self.conn), independent)
        self.assertEqual(stats.total(self.conn), 4)

    def test_view_describes_itself_and_reads_params(self):
        self.assertTrue(default_view().is_default)
        v = view_from_params({"include_duplicates": "true", "include_synthetic": "0"})
        self.assertEqual(v.inclusions, ["include_duplicates"])
        self.assertEqual(v.describe()["included"], ["duplicates linked to another row"])

    def test_exclusion_reasons_of_a_record(self):
        rows = {r["threat_id"]: dict(r) for r in self.conn.execute("SELECT * FROM threats")}
        self.assertEqual(exclusion_reasons(rows["NVD-CVE-2026-0001"]), [])
        for inclusion, tid in EXCLUDED_BY.items():
            self.assertEqual(len(exclusion_reasons(rows[tid])), 1, tid)


class TestStats(_DB):
    def test_overview_keeps_kinds_apart(self):
        ov = stats.overview(self.conn)
        t = ov["tiles"]
        self.assertEqual((t["total"], t["vulnerabilities"]), (4, 3))
        self.assertEqual((t["vulnerabilities_classic"], t["vulnerabilities_ai_specific"]), (1, 2))
        self.assertEqual(t["vulnerabilities_kev"], 1)
        self.assertEqual(t["distinct_products"], 2)          # OpenClaw / openclaw counted once
        self.assertEqual({r["value"]: r["count"] for r in ov["by_item_type"]}, {"vulnerability": 3, "technique": 1})
        # Month only when known to the month: the year-only GHSA is left out and counted apart.
        self.assertEqual(ov["by_publication_month"]["items"], [{"month": "2026-01", "count": 1},
                                                               {"month": "2026-02", "count": 1}])
        self.assertEqual(ov["by_publication_month"]["vulnerabilities_without_month"], 1)

    def test_axes_put_out_of_category_values_apart(self):
        a = stats.axes(self.conn)
        self.assertNotIn("not_applicable", [c["value"] for c in a["asi"]["categories"]])
        self.assertIn("not_applicable", [c["value"] for c in a["asi"]["out_of_category"]])
        self.assertIn("other", [c["value"] for c in a["weakness"]["out_of_category"]])
        self.assertIn("not_ai_specific", [c["value"] for c in a["ai"]["categories"]])
        self.assertEqual(a["ai"]["by_confidence"]["low"], 1)
        self.assertEqual(a["ai"]["low_confidence_share"], 0.25)
        only_high = stats.axes(self.conn, confidence={"ai": ["medium"]})
        self.assertEqual(only_high["ai"]["total"], 3)

    def test_crosstab_products_severity(self):
        ct = stats.crosstab(self.conn)
        self.assertEqual(ct["cells"]["authz"]["not_ai_specific"], 1)
        self.assertEqual(ct["total"], 3)                       # vulnerabilities only by default
        p = stats.products(self.conn)
        top = p["top"][0]
        self.assertEqual((top["product"], top["count"], top["product_sources"]), ("openclaw", 2, ["package"]))
        self.assertEqual(sum(r["count"] for r in top["raw_names"]), 2)      # raw names kept, with their vendor
        self.assertEqual(stats.products(self.conn, exclude=["OpenClaw"])["vulnerabilities"], 1)
        s = stats.severity(self.conn)
        self.assertNotIn("average", json.dumps(s))
        self.assertEqual(s["by_source_and_severity"]["cvss_computed"], {"critical": 1})
        self.assertEqual(s["kev"]["count"], 1)

    def test_severity_by_source_never_averaged_kev_listed(self):
        s = stats.severity(self.conn)
        self.assertEqual([x["source"] for x in s["sources"]][:6],
                         ["cvss", "cvss_computed", "vendor", "estimated", "not_applicable", "unknown"])
        self.assertEqual(sum(x["total"] for x in s["sources"]), s["vulnerabilities"])     # each vulnerability once
        self.assertEqual(next(x for x in s["sources"] if x["source"] == "estimated")["total"], 0)  # listed, even empty
        self.assertNotIn("vulnerability", s["other_item_types"])                         # other types apart
        self.assertNotRegex(json.dumps(s), r"average|mean|avg")
        self.assertEqual(len(s["kev"]["items"]), s["kev"]["count"])
        dates = [k["kev_date_added"] for k in s["kev"]["items"]]
        self.assertEqual(dates, sorted(dates, reverse=True))
        self.assertEqual(s["kev"]["ransomware_known"], sum(k["kev_ransomware_use"] == "Known" for k in s["kev"]["items"]))

    def test_list_filters_search_and_record(self):
        lst = stats.list_threats(self.conn, filters={"ai_category": ["LLM01", "LLM06"], "item_type": "vulnerability"})
        self.assertEqual(lst["total"], 2)
        self.assertEqual(stats.list_threats(self.conn, filters={"q": "100%"})["total"], 1)
        self.assertEqual(stats.list_threats(self.conn, filters={"q": "match_term"})["total"], 1)
        self.assertEqual(stats.list_threats(self.conn, filters={"q": "_"})["total"], 1)   # literal underscore
        self.assertEqual([i["threat_id"] for i in stats.list_threats(self.conn, filters={"q": "VLLM"})["items"]],
                         ["GHSA-aaaa-bbbb-cccc"])                                      # found by its product only
        self.assertEqual(stats.list_threats(self.conn, filters={"kev": "1"})["total"], 1)
        self.assertEqual(stats.list_threats(self.conn, filters={"flag": "relevance_review"})["total"], 1)
        with self.assertRaises(ValueError):
            stats.list_threats(self.conn, filters={"flag": "x' OR 1=1 --"})
        rec = stats.get_threat(self.conn, "EUVD-2026-1")
        self.assertEqual(rec["duplicate_of_threat_id"], "NVD-CVE-2026-0001")
        self.assertEqual(rec["excluded_by"], ["duplicates linked to another row"])
        self.assertEqual(stats.get_threat(self.conn, "NVD-CVE-2026-0001")["duplicates"], ["EUVD-2026-1"])

    def test_breakdown_column_is_whitelisted(self):
        with self.assertRaises(ValueError):
            stats.breakdown(self.conn, "1; DROP TABLE threats")

    def test_read_only_connection_refuses_writes(self):
        with self.assertRaises(sqlite3.OperationalError):
            self.conn.execute("DELETE FROM threats")


class TestAgentFiguresAgree(_DB):
    """The overview and the Trois axes page give the same agent figures: vulnerabilities only."""

    def test_overview_agents_match_the_agent_axis(self):
        rw = sqlite3.connect(self.db)
        # an agent-linked technique must not be added to the vulnerabilities
        rw.execute("UPDATE threats SET asi_category = 'ASI01' WHERE threat_id = 'ATLAS-AML.T0051'")
        rw.commit()
        rw.close()
        ag = stats.overview(self.conn)["agents"]
        asi = stats.axes(self.conn, item_type="vulnerability")["asi"]
        values = {i["value"]: i["count"] for i in asi["categories"] + asi["out_of_category"]}
        specific = sum(n for v, n in values.items() if v and v.startswith("ASI"))
        self.assertEqual(ag["agent_specific"], specific)
        self.assertEqual(ag["classic"], values.get("not_agent_specific", 0))
        self.assertEqual(ag["undetermined"], values.get("unknown", 0))
        self.assertEqual(ag["linked"], asi["total"] - values.get("not_applicable", 0))
        self.assertEqual(ag["by_item_type"].get("technique"), 1)
        self.assertEqual(ag["linked"], ag["by_item_type"]["vulnerability"])


class TestAxisReference(_DB):
    """Page Trois axes: each value with its confidence split; the standards' names and links (static)."""

    def test_each_value_has_its_confidence_split(self):
        a = stats.axes(self.conn, item_type="vulnerability")
        for axis in stats.AXES:
            for item in a[axis]["categories"] + a[axis]["out_of_category"]:
                self.assertEqual(sum(item["by_confidence"].values()), item["count"], (axis, item))
            self.assertEqual(sum(i["by_confidence"]["low"] for i in a[axis]["categories"] + a[axis]["out_of_category"]),
                             a[axis]["by_confidence"]["low"])
        ai = {i["value"]: i for i in a["ai"]["categories"] + a["ai"]["out_of_category"]}
        self.assertEqual(ai["not_ai_specific"]["by_confidence"], {"high": 0, "medium": 0, "low": 1})

    def test_reference_names_links_and_cwes(self):
        from core.data_quality import AI_CATEGORIES, WEAKNESS_CLASSES
        from core.taxonomy import axis_reference
        r = axis_reference()
        self.assertEqual([c["id"] for c in r["weakness"]["categories"]], list(WEAKNESS_CLASSES))
        self.assertEqual([c["id"] for c in r["ai"]["categories"]], list(AI_CATEGORIES))
        self.assertEqual(len(r["asi"]["categories"]), 10)
        ai = {c["id"]: c for c in r["ai"]["categories"]}
        self.assertEqual(ai["LLM01"]["name"], "Prompt Injection")
        self.assertEqual(ai["LLM10"]["name"], "Unbounded Consumption")
        self.assertIn("atlas.mitre.org", ai["adversarial_ml"]["url"])
        self.assertIsNone(ai["not_ai_specific"]["name"])
        w = {c["id"]: c for c in r["weakness"]["categories"]}
        self.assertIn("CWE-22", [c["id"] for c in w["path_traversal"]["cwes"]])
        self.assertEqual(w["path_traversal"]["cwes"][0]["url"].split("/")[-1], f"{w['path_traversal']['cwes'][0]['id'][4:]}.html")
        for c in w["other"]["cwes"]:  # specific entries come before the generic ones
            if not c["generic"]:
                self.assertFalse(any(x["generic"] for x in w["other"]["cwes"][:w["other"]["cwes"].index(c)]))
        for axis in ("weakness", "ai", "asi"):
            self.assertTrue(r[axis]["standard"]["url"].startswith("https://"))
            self.assertTrue(r[axis]["standard"]["license"])


class TestRuleDrift(_DB):
    """Rows whose stored classification differs from the current rules, per axis (Méthode et sources)."""

    def _align_to_rules(self):
        from core.agent_rules import classify_asi
        from core.classification_rules import classify
        rw = sqlite3.connect(self.db)
        rw.row_factory = sqlite3.Row
        # weakness and AI first: the agent axis reads the stored AI category, as --refresh does
        for axes, rule in ((("weakness", "ai"), classify), (("asi",), classify_asi)):
            cols = [c for ax in axes for c in stats.DRIFT_AXES[ax]]
            for r in rw.execute("SELECT * FROM threats").fetchall():
                now = rule(dict(r))
                rw.execute(f"UPDATE threats SET {', '.join(c + ' = ?' for c in cols)} WHERE id = ?",
                           [now[c] for c in cols] + [r["id"]])
            rw.commit()
        self.addCleanup(rw.close)
        return rw

    def test_counts_per_axis_never_manual_unclassified_or_synthetic(self):
        rw = self._align_to_rules()
        d = stats.rule_drift(self.conn)
        for axis in stats.DRIFT_AXES:
            self.assertEqual((d[axis]["differs"], d[axis]["in_view"]["differs"]), (0, 0), axis)
        self.assertEqual(d["weakness"]["checked"], len(ROWS) - 1)  # every row but the synthetic one
        self.assertEqual(d["weakness"]["in_view"]["checked"], 4)    # the default view
        upd = lambda sql, tid: rw.execute(sql, (tid,))  # noqa: E731
        upd("UPDATE threats SET weakness_class = 'xss' WHERE threat_id = ?", "NVD-CVE-2026-0001")   # value, in view
        upd("UPDATE threats SET ai_confidence = 'high' WHERE threat_id = ?", "GHSA-aaaa-bbbb-cccc")  # confidence only
        upd("UPDATE threats SET weakness_class = 'xss' WHERE threat_id = ?", "EUVD-2026-1")         # duplicate
        upd("UPDATE threats SET asi_category = 'ASI09', asi_method = 'manual' WHERE threat_id = ?",
            "NVD-CVE-2026-0002")                                                                     # by hand
        upd("UPDATE threats SET asi_category = NULL WHERE threat_id = ?", "ATLAS-AML.T0051")       # not classified
        upd("UPDATE threats SET weakness_class = 'xss', ai_category = 'LLM09' WHERE threat_id = ?", "CENSYS-1")
        rw.commit()
        rw.close()
        d = stats.rule_drift(self.conn)
        w, ai, asi = d["weakness"], d["ai"], d["asi"]
        self.assertEqual((w["differs"], w["value_differs"], w["in_view"]["differs"]), (2, 2, 1))
        self.assertEqual({e["threat_id"] for e in w["examples"]}, {"NVD-CVE-2026-0001", "EUVD-2026-1"})
        self.assertEqual((ai["differs"], ai["value_differs"], ai["in_view"]["differs"]), (1, 0, 1))
        self.assertEqual((asi["differs"], asi["manual"], asi["unclassified"]), (0, 1, 1))
        self.assertEqual(asi["checked"], len(ROWS) - 3)
        self.assertIn("rule_drift", stats.audit(self.conn))

    def test_audit_script_prints_the_counter(self):
        self._align_to_rules().close()
        import contextlib
        import importlib.util
        import io
        spec = importlib.util.spec_from_file_location("audit_counts", ROOT / "scripts" / "audit_counts.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            mod.main(["--db", self.db])
        line = [x for x in buf.getvalue().splitlines() if x.startswith("Stored classification differing")]
        self.assertEqual(len(line), 1)
        self.assertIn("weakness 0/8", line[0])
        self.assertIn("in the view 0/4", line[0])


class TestApiMatchesAudit(_DB):
    """The /v1 figures are those of scripts/audit_counts.py: same functions."""

    def setUp(self):
        super().setUp()
        from api.app import app
        import importlib.util
        spec = importlib.util.spec_from_file_location("audit_counts", ROOT / "scripts" / "audit_counts.py")
        self.audit = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.audit)
        self.patch = patch.object(paths, "THREATS_DB", self.db)
        self.patch.start()
        self.client = TestClient(app)

    def tearDown(self):
        self.patch.stop()
        super().tearDown()

    def get(self, url):
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def norm(self, x):
        return json.loads(json.dumps(x, default=str))

    def test_every_figure_matches_the_audit(self):
        for params in ({}, {"include_duplicates": True}, {k: True for k in INCLUSIONS}):
            audit = self.norm(self.audit.collect(self.db, **params))
            qs = "?" + "&".join(f"{k}=true" for k in params) if params else ""
            self.assertEqual(self.get(f"/v1/overview{qs}"), audit["overview"], params)
            self.assertEqual(self.get(f"/v1/axes{qs}"), audit["axes"], params)
            self.assertEqual(self.get(f"/v1/crosstab{qs}"), audit["crosstab"], params)
            self.assertEqual(self.get(f"/v1/products{qs}"), audit["products"], params)
            self.assertEqual(self.get(f"/v1/severity{qs}"), audit["severity"], params)
        self.assertEqual(self.get("/v1/overview")["tiles"]["total"], 4)
        self.assertEqual(self.get("/v1/overview?include_synthetic=true&include_non_relevant=true"
                                  "&include_duplicates=true&include_disabled_sources=true")["tiles"]["total"], 8)

    def test_agent_figures_match_the_audit_and_an_independent_count(self):
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE threats SET asi_category = 'unknown' WHERE threat_id = 'NVD-CVE-2026-0001'")
        conn.execute("UPDATE threats SET asi_category = 'not_agent_specific' WHERE threat_id = 'ATLAS-AML.T0051'")
        conn.execute("UPDATE threats SET asi_category = 'ASI03' WHERE threat_id = 'EUVD-2026-1'")   # a duplicate
        conn.commit()
        conn.close()
        got = self.get("/v1/overview")["agents"]
        self.assertEqual(got, self.norm(self.audit.collect(self.db))["overview"]["agents"])
        # vulnerabilities only: the ATLAS technique (not_agent_specific) is listed in by_item_type, not added
        self.assertEqual({k: got[k] for k in ("linked", "agent_specific", "classic", "undetermined")},
                         {"linked": 3, "agent_specific": 2, "classic": 0, "undetermined": 1})
        self.assertEqual(got["agent_specific"] + got["classic"] + got["undetermined"], got["linked"])
        self.assertEqual(got["by_item_type"], {"vulnerability": 3, "technique": 1})
        # independent count, straight SQL on the default view
        raw = sqlite3.connect(self.db)
        n = raw.execute(f"SELECT COUNT(*) FROM threats WHERE {default_view().where} "
                        "AND item_type = 'vulnerability' AND asi_category LIKE 'ASI%'").fetchone()[0]
        raw.close()
        self.assertEqual(n, got["agent_specific"])
        # the duplicate counts only when duplicates are included
        self.assertEqual(self.get("/v1/overview?include_duplicates=true")["agents"]["agent_specific"], 3)

    def test_list_and_record(self):
        lst = self.get("/v1/threats?ai_category=LLM01&ai_category=LLM06")
        self.assertEqual(lst["total"], 3)
        self.assertEqual(self.get("/v1/threats?include_duplicates=true")["total"], 5)
        rec = self.get("/v1/threats/CENSYS-1")
        self.assertEqual(rec["excluded_by"], ["synthetic placeholder rows"])
        self.assertNotIn("test_payload", rec)
        self.assertEqual(self.client.get("/v1/threats/NOPE").status_code, 404)
        self.assertEqual(self.client.get("/v1/threats?flag=nope").status_code, 422)

    def test_pagination_total_and_truncation(self):
        url = "/v1/threats?include_duplicates=true&page_size=2"
        pages = [self.get(f"{url}&page={p}") for p in (1, 2, 3, 4)]
        self.assertEqual([(x["total"], x["pages"], x["returned"]) for x in pages[:3]], [(5, 3, 2), (5, 3, 2), (5, 3, 1)])
        self.assertEqual([x["truncated"] for x in pages], [True, True, True, True])
        self.assertEqual([x["has_next"] for x in pages], [True, True, False, False])
        self.assertEqual([x["has_previous"] for x in pages], [False, True, True, True])
        self.assertEqual(pages[3]["items"], [])                           # past the last page: empty, not an error
        ids = [i["threat_id"] for x in pages for i in x["items"]]
        self.assertEqual(len(ids), 5)
        self.assertEqual(len(set(ids)), 5)                                # no overlap, no gap
        whole = self.get("/v1/threats?include_duplicates=true")
        self.assertEqual((whole["truncated"], whole["has_next"], whole["returned"]), (False, False, 5))
        self.assertEqual([i["threat_id"] for i in whole["items"]], ids)   # same stable order
        for bad in ("page=0", "page_size=0", "page_size=201", "page=x"):
            self.assertEqual(self.client.get(f"/v1/threats?{bad}").status_code, 422, bad)

    def test_publication_period_includes_both_days(self):
        everything = self.get("/v1/threats?include_duplicates=true")["items"]
        # the pipeline stores days (core.data_quality.published_day); the fixture also holds a bare year
        days = [i["published_at"] for i in everything if len(i["published_at"] or "") == 10]
        first, last = min(days), max(days)
        whole = self.get(f"/v1/threats?include_duplicates=true&published_from={first}&published_to={last}")
        self.assertEqual(whole["total"], len(days))
        one_day = self.get(f"/v1/threats?include_duplicates=true&published_from={last}&published_to={last}")
        self.assertEqual({i["published_at"][:10] for i in one_day["items"]}, {last})
        self.assertGreater(one_day["total"], 0)
        for bad in ("published_from=2026-1-1", "published_to=yesterday", "published_from=2026-01-01T00:00"):
            self.assertEqual(self.client.get(f"/v1/threats?{bad}").status_code, 422, bad)
        conn = stats.connect_ro(self.db)
        try:
            with self.assertRaises(ValueError):                              # the export script refuses it too
                stats.list_threats(conn, None, {"published_to": "2026-13"})
        finally:
            conn.close()

    def test_read_only_and_security_headers(self):
        r = self.client.get("/v1/view")
        self.assertEqual(r.headers["x-content-type-options"], "nosniff")
        self.assertIn("default-src 'none'", r.headers["content-security-policy"])
        self.assertTrue(r.json()["default"])
        for path in ("/v1/threats", "/v1/overview", "/v1/threats/NVD-CVE-2026-0001"):
            for method in ("post", "put", "patch", "delete"):
                self.assertEqual(getattr(self.client, method)(path).status_code, 405, (method, path))
        before = os.path.getmtime(self.db)
        self.get("/v1/overview")
        self.get("/v1/threats?q=x")
        self.assertEqual(os.path.getmtime(self.db), before)

    def test_audit_script_cli_runs(self):
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(self.audit.main(["--db", self.db]), 0)
        self.assertIn("Threats: 4", buf.getvalue())
        self.assertIn("VIEW: default", buf.getvalue())


class TestCollectionLog(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        create_database(self.db)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def last(self):
        conn = stats.connect_ro(self.db)
        try:
            return collection_log.last_runs(conn)
        finally:
            conn.close()

    def test_runs_are_recorded(self):
        self.assertEqual(self.last(), {"last_success": None, "last_run": None})
        rid = collection_log.start_run(self.db, "manual", {"only": ["NVD"]})
        self.assertEqual(self.last()["last_run"]["status"], "running")
        collection_log.finish_run(self.db, rid, "partial", {"NVD": 3}, ["OSV"], 3, 0)
        self.assertIsNone(self.last()["last_success"])
        rid = collection_log.start_run(self.db, "orchestrator")
        collection_log.finish_run(self.db, rid, "success", {"NVD": 1}, [], 1, 0)
        last = self.last()
        self.assertEqual((last["last_success"]["id"], last["last_success"]["trigger"]), (rid, "orchestrator"))
        with self.assertRaises(ValueError):
            collection_log.finish_run(self.db, rid, "running")

    def test_pipeline_writes_the_journal(self):
        from pipeline import process
        with patch.object(process, "_run_pipeline",
                          return_value={"source_counts": {"NVD": 2}, "failed_sources": [], "inserted": 2,
                                        "updated": 0}):
            process.run_pipeline(db_path=self.db)
        self.assertEqual(self.last()["last_success"]["source_counts"], {"NVD": 2})
        with patch.object(process, "_run_pipeline",
                          return_value={"source_counts": {"NVD": 0}, "failed_sources": ["NVD"], "inserted": 0,
                                        "updated": 0}):
            process.run_pipeline(db_path=self.db, trigger="orchestrator")
        self.assertEqual(self.last()["last_run"]["status"], "partial")
        with patch.object(process, "_run_pipeline", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                process.run_pipeline(db_path=self.db)
        self.assertEqual(self.last()["last_run"]["status"], "failed")
        conn = sqlite3.connect(self.db)
        self.assertEqual(conn.execute("SELECT error FROM collection_runs ORDER BY id DESC").fetchone()[0],
                         "RuntimeError")   # the type only, no message (no path leak)
        conn.close()


class TestEveryConsumerUsesTheView(unittest.TestCase):
    def test_scanner_loads_the_default_view(self):
        tmp = tempfile.mkdtemp()
        try:
            db = os.path.join(tmp, "threats.db")
            build_db(db)
            from testing.agent_scanner import AgentVulnerabilityScanner
            got = {t["threat_id"] for t in AgentVulnerabilityScanner(object(), db_path=db).load_threats()}
            self.assertEqual(len(got), 4)
            self.assertNotIn("CENSYS-1", got)
        finally:
            shutil.rmtree(tmp)

    def test_streamlit_threat_queries_go_through_the_view(self):
        for page in ("dashboard/main.py", "dashboard/pages/intelligence.py", "dashboard/pages/catalog.py",
                     "dashboard/pages/operations.py"):
            text = (ROOT / page).read_text(encoding="utf-8")
            for m in re.finditer(r"FROM threats\b(.{0,40})", text, re.S):
                self.assertIn("WHERE", m.group(1), f"{page}: {m.group(0)!r}")
        for page in ("dashboard/main.py", "dashboard/pages/intelligence.py", "dashboard/pages/catalog.py"):
            self.assertIn("sidebar_view()", (ROOT / page).read_text(encoding="utf-8"), page)

    def test_api_listens_locally_by_default(self):
        text = (ROOT / "api" / "app.py").read_text(encoding="utf-8")
        self.assertIn('os.getenv("ASIF_API_HOST", "127.0.0.1")', text)
        self.assertNotIn('host="0.0.0.0"', text)



class SummaryTest(unittest.TestCase):
    """List rows carry the start of the description, cut on a whole word."""

    def test_cut_on_a_word_with_an_ellipsis(self):
        text = "CVE-2026-0001: " + " ".join(f"mot{i}" for i in range(80))
        out = stats.text_summary(text, limit=40)
        self.assertTrue(out.startswith("mot0 mot1"))                   # identifier prefix removed
        self.assertTrue(out.endswith("…"))
        self.assertLessEqual(len(out), 41)
        self.assertIn(out[:-1], text)                                   # whole words only
        self.assertTrue(text.split(": ", 1)[1].startswith(out[:-1] + " "))
        self.assertEqual(stats.text_summary("Court.\n  texte"), "Court. texte")
        self.assertIsNone(stats.text_summary("  "))
        self.assertEqual(stats.text_summary("### Summary\nRay is a **distributed** `framework`."),
                         "Ray is a distributed framework.")
        self.assertEqual(stats.text_summary("x" * 50, limit=10), "x" * 10 + "…")

    def test_list_items_have_a_summary_not_the_description(self):
        tmp = tempfile.mkdtemp()
        try:
            db = os.path.join(tmp, "threats.db")
            build_db(db)
            conn = stats.connect_ro(db)
            try:
                items = stats.list_threats(conn)["items"]
            finally:
                conn.close()
            self.assertTrue(items)
            for it in items:
                self.assertNotIn("description", it)
                self.assertIn("summary", it)
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
