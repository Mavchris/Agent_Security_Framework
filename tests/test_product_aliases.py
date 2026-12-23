"""config/product_aliases.json (display normalisation of product names), the
product keys of core.product_aliases and its read-only report: one group per
raw name, members as stored (lower-cased), evidence for each group and each
vendor decision, generic names split by vendor, the same keys for the figures,
the exclusion and the catalogue filter, no write."""

import hashlib
import os
import shutil
import sqlite3
import tempfile
import unittest
import unittest.mock

from scripts import product_aliases_report as rep
from tests.test_views_stats import build_db


class AliasesConfigTest(unittest.TestCase):
    def test_every_group_is_explained_and_no_name_is_in_two_groups(self):
        aliases = rep.load_aliases()
        idx = rep.member_index(aliases)                  # raises on a name in two groups
        self.assertEqual(len(idx), sum(len(g["members"]) for g in aliases["groups"].values()))
        for name, g in aliases["groups"].items():
            self.assertTrue(g["why"].strip(), name)
            self.assertGreaterEqual(len(g["members"]), 2, name)
            for m in g["members"]:
                self.assertEqual(m, m.lower(), f"{name}: members are stored lower-cased")
        for doubtful in aliases["not_grouped"]:
            self.assertNotIn(doubtful, idx, "a doubtful case must not be grouped")
        split, same = aliases["split_by_vendor"], aliases["same_product_vendors"]
        self.assertEqual(set(split) & set(same), set(), "a name is either split by vendor or one product")
        for name, why in list(split.items()) + list(same.items()):
            self.assertEqual(name, name.lower())
            self.assertTrue(why.strip(), name)
        self.assertIn("mcp_server", split)

    def test_a_split_name_cannot_also_be_grouped(self):
        with self.assertRaises(ValueError):
            rep.member_index({"groups": {"a": {"members": ["x", "y"]}}, "split_by_vendor": {"y": "two vendors"}})

    def test_product_keys(self):
        from core.product_aliases import Products
        p = Products({"groups": {"openclaw": {"members": ["npm/openclaw", "openclaw"]}},
                      "split_by_vendor": {"mcp_server": "GitHub and Jenkins"}})
        self.assertEqual(p.key("npm/OpenClaw", "x"), "openclaw")
        self.assertEqual(p.key("MCP_Server", "GitHub"), "mcp_server (github)")
        self.assertEqual(p.key("mcp_server", None), "mcp_server (?)")
        self.assertEqual(p.key("Other", "v"), "other")
        self.assertEqual(p.key_condition("openclaw"),
                         ("(lower(product) IN (?,?))", ["npm/openclaw", "openclaw"]))
        self.assertEqual(p.key_condition("mcp_server (jenkins)"),
                         ("(lower(product) = ? AND lower(trim(vendor)) = ?)", ["mcp_server", "jenkins"]))
        self.assertEqual(p.key_condition("mcp_server (?)")[1], ["mcp_server"])
        self.assertEqual(p.key_condition("Other"), ("(lower(product) IN (?))", ["other"]))

    def test_a_name_in_two_groups_is_refused(self):
        with self.assertRaises(ValueError):
            rep.member_index({"groups": {"a": {"members": ["x", "y"]}, "b": {"members": ["y", "z"]}}})


class AliasesReportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        build_db(self.db)
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE threats SET product = 'npm/openclaw' WHERE threat_id = 'GHSA-aaaa-bbbb-cccc'")
        conn.commit()
        conn.close()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_counts_before_and_after_read_only(self):
        with open(self.db, "rb") as f:
            before = hashlib.sha256(f.read()).hexdigest()
        aliases = {"groups": {"openclaw": {"members": ["npm/openclaw", "openclaw"], "why": "same project"}},
                   "not_grouped": {}}
        from core import stats
        conn = stats.connect_ro(self.db)
        try:
            out = rep.report(conn, aliases)
        finally:
            conn.close()
        self.assertEqual(out["distinct_before"] - out["distinct_after"], 1)
        # raw names kept as stored ("OpenClaw" and "openclaw" are already one product, case aside)
        self.assertEqual(sorted({r["product"].lower() for r in out["groups"]["openclaw"]}), ["npm/openclaw", "openclaw"])
        self.assertEqual(rep.ecosystem("npm/openclaw"), "npm")
        self.assertIsNone(rep.ecosystem("openclaw"))
        with open(self.db, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), before)
        self.assertFalse(os.path.exists(self.db + "-wal"))



class DisplayNamesTest(unittest.TestCase):
    def test_prefix_dropped_unless_two_products_would_read_the_same(self):
        from core.product_aliases import display_names
        self.assertEqual(display_names(["pypi/torch", "npm/@anthropic-ai/claude-code", "vllm"]),
                         {"pypi/torch": "torch", "npm/@anthropic-ai/claude-code": "@anthropic-ai/claude-code",
                          "vllm": "vllm"})
        self.assertEqual(display_names(["pypi/ray", "ray", "npm/x"]), {"pypi/ray": "pypi/ray", "ray": "ray", "npm/x": "x"})

    def test_no_two_products_of_the_data_read_the_same(self):
        """On the real database when present: every product key keeps its own name once the prefix is dropped."""
        from core import paths, stats
        from core.product_aliases import display_names
        if not os.path.exists(paths.THREATS_DB):
            self.skipTest("no database")
        conn = stats.connect_ro(paths.THREATS_DB)
        try:
            keys = stats._product_table(conn, "1 = 1", [])          # every row, not only the default view
        finally:
            conn.close()
        names = display_names(keys)
        self.assertEqual([k for k, v in names.items() if v == k and rep.ECOSYSTEM.match(k)], [])


class ProductKeysInStatsTest(unittest.TestCase):
    """Figures, exclusion and catalogue filter count the same rows per key."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        build_db(self.db)
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE threats SET product = 'npm/openclaw' WHERE threat_id = 'GHSA-aaaa-bbbb-cccc'")
        conn.commit()
        conn.close()
        from core import product_aliases as pa
        conf = {"groups": {"openclaw": {"members": ["npm/openclaw", "openclaw"], "why": "same"}},
                "split_by_vendor": {}}
        self._patch = unittest.mock.patch.object(pa, "_default", lambda: pa.Products(conf))
        self._patch.start()

    def tearDown(self):
        self._patch.stop()
        shutil.rmtree(self.tmp)

    def test_group_counted_once_excluded_and_filtered_alike(self):
        from core import stats
        conn = stats.connect_ro(self.db)
        try:
            from core.views import default_view
            n = conn.execute(f"SELECT COUNT(*) FROM threats WHERE {default_view().where} AND item_type = "
                             "'vulnerability' AND lower(product) IN ('npm/openclaw', 'openclaw')").fetchone()[0]
            self.assertGreaterEqual(n, 2)
            p = stats.products(conn)
            top = {t["product"]: t for t in p["top"]}
            self.assertEqual(top["openclaw"]["count"], n)
            self.assertEqual(sorted({r["product"].lower() for r in top["openclaw"]["raw_names"]}),
                             ["npm/openclaw", "openclaw"])
            self.assertEqual({r["ecosystem"] for r in top["openclaw"]["raw_names"]}, {"npm", None})
            self.assertEqual(stats.overview(conn)["tiles"]["distinct_products"], p["distinct_products"])
            ex = stats.products(conn, exclude=["OpenClaw"])
            self.assertEqual(ex["excluded_products"], ["openclaw"])
            self.assertEqual(ex["with_product"], p["with_product"] - n)
            self.assertNotIn("openclaw", {t["product"] for t in ex["top"]})
            listed = stats.list_threats(conn, filters={"product": "openclaw", "item_type": "vulnerability"})
            self.assertEqual(listed["total"], n)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
