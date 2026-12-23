"""
French notes of config/ shown with a record's reasons (Vague D1 part 5).

The rules write their reasons in English and quote two kinds of notes kept in
config/: the note of an ATLAS entry (why, in config/atlas_category_map.json)
and the description of an agent product (config/agent_products.json). Their
French versions sit next to them (why_fr, products_fr). notes_fr() gives the
pairs that a record's reasons quote, so the card shows the French note in
place of the English one; the English stays the reference (rules, raw text).
"""

import json
from functools import lru_cache
from typing import Dict

from core.agent_rules import AGENT_PRODUCTS_PATH
from core.classification_rules import ATLAS_MAP_PATH

PARENT = (" (from parent technique)", " (règle héritée de la technique parente)")


@lru_cache(maxsize=1)
def all_notes() -> Dict[str, str]:
    """English note -> French note, for every ATLAS note and agent product description."""
    out = {}
    with open(ATLAS_MAP_PATH, encoding="utf-8") as f:
        atlas = json.load(f)
    for section in ("techniques", "case_studies"):
        for entry in atlas[section].values():
            en, fr = entry["why"], entry.get("why_fr")
            if not fr:
                continue
            out[en] = fr
            # the card also reads the note without the inherited suffix
            if en.endswith(PARENT[0]) and fr.endswith(PARENT[1]):
                out.setdefault(en[:-len(PARENT[0])], fr[:-len(PARENT[1])])
    with open(AGENT_PRODUCTS_PATH, encoding="utf-8") as f:
        products = json.load(f)
    for key, en in products["products"].items():
        fr = products.get("products_fr", {}).get(key)
        if fr:
            out.setdefault(en, fr)
    return out


def notes_fr(row: dict) -> Dict[str, str]:
    """The notes a record's reasons quote, English -> French."""
    text = "\n".join(row.get(k) or "" for k in ("classification_reason", "asi_reason"))
    if not text:
        return {}
    return {en: fr for en, fr in all_notes().items() if en and en in text}
