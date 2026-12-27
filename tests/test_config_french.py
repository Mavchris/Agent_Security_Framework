"""French notes kept next to the English ones in config/ (shown by the
web front through /v1; the English stays the reference the rules write in their reasons):
why_fr in config/atlas_category_map.json, products_fr in
config/agent_products.json. Fails when a translation is missing, empty, left
in English, or names an entry that no longer exists."""

import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load(name):
    with open(os.path.join(ROOT, "config", name), encoding="utf-8") as f:
        return json.load(f)


class FrenchNotesTest(unittest.TestCase):
    def test_every_atlas_note_has_a_french_note(self):
        m = _load("atlas_category_map.json")
        missing, same = [], []
        for section in ("techniques", "case_studies"):
            for key, entry in m[section].items():
                fr = (entry.get("why_fr") or "").strip()
                if not fr:
                    missing.append(key)
                elif fr == entry["why"].strip():
                    same.append(key)
        self.assertEqual(missing, [], "ATLAS entries without why_fr")
        self.assertEqual(same, [], "why_fr left in English")

    def test_every_agent_product_description_has_a_french_one(self):
        p = _load("agent_products.json")
        fr = p.get("products_fr", {})
        self.assertEqual(sorted(set(p["products"]) - set(fr)), [], "products without a French description")
        self.assertEqual(sorted(set(fr) - set(p["products"])), [], "French descriptions of products no longer listed")
        for k, v in fr.items():
            self.assertTrue(v.strip(), k)
            self.assertNotEqual(v.strip(), p["products"][k].strip(), f"{k}: left in English")

    def test_the_rules_still_read_the_english(self):
        from core.agent_rules import agent_products
        from core.classification_rules import classify_ai
        self.assertEqual(agent_products()["openclaw"], _load("agent_products.json")["products"]["openclaw"])
        ai, _, _, why = classify_ai({"threat_id": "ATLAS-AML.T0051", "source": "MITRE ATLAS", "item_type": "technique"},
                                    "not_applicable")
        self.assertTrue(why.startswith("ATLAS AML.T0051"))
        self.assertNotIn("injection de prompt", why)


    def test_a_record_gets_the_french_of_the_notes_its_reasons_quote(self):
        from core.config_notes import notes_fr
        row = {"classification_reason": "weakness: technique: not a flaw | ai: ATLAS AML.T0002.000: "
                                        "acquiring public datasets/models/configs: preparation step (from parent technique)",
               "asi_reason": "classic flaw in an agent product or component; agent: agent product langflow "
                             "(builder of LLM agent flows with tools (Langflow))"}
        got = notes_fr(row)
        self.assertEqual(got["acquiring public datasets/models/configs: preparation step"],
                         "récupération de jeux de données, modèles ou configurations publics : étape de préparation")
        self.assertTrue(got["acquiring public datasets/models/configs: preparation step (from parent technique)"]
                        .endswith("(règle héritée de la technique parente)"))
        self.assertEqual(got["builder of LLM agent flows with tools (Langflow)"],
                         "constructeur de flux d'agents LLM dotés d'outils (Langflow)")
        self.assertEqual(notes_fr({"classification_reason": "weakness: CWE-79 -> xss | ai: flaw with no AI "
                                                            "mechanism named in the text"}), {})

    def test_the_record_route_gives_them(self):
        from fastapi.testclient import TestClient
        from unittest.mock import patch
        import shutil
        import sqlite3
        import tempfile
        from api.app import app
        from core import paths
        from tests.test_views_stats import build_db
        tmp = tempfile.mkdtemp()
        try:
            db = os.path.join(tmp, "threats.db")
            build_db(db)
            conn = sqlite3.connect(db)
            conn.execute("UPDATE threats SET asi_reason = 'classic flaw in an agent product or component; agent: "
                         "agent product dify (LLM application and agent builder with tools (Dify))' "
                         "WHERE threat_id = 'NVD-CVE-2026-0001'")
            conn.commit()
            conn.close()
            with patch.object(paths, "THREATS_DB", db):
                rec = TestClient(app).get("/v1/threats/NVD-CVE-2026-0001").json()
                self.assertEqual(rec["notes_fr"], {"LLM application and agent builder with tools (Dify)":
                                                   "constructeur d'applications LLM et d'agents dotés d'outils (Dify)"})
                self.assertEqual(TestClient(app).get("/v1/threats/NVD-CVE-2026-0002").json()["notes_fr"], {})
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
