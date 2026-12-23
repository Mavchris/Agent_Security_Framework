"""The reason templates the catalogue translates (web/src/lib/reason_templates.json)
must be exactly the ones the rules can write. When a rule's reason changes:
python -m core.reason_templates --write, then a French sentence pattern in
web/src/lib/reasons.ts (web/src/lib/reasons.test.ts checks it)."""

import json

from core import reason_templates


def test_reason_template_file_matches_the_rules():
    with open(reason_templates.JSON_PATH, encoding="utf-8") as f:
        stored = json.load(f)
    assert stored == reason_templates.extract(), \
        "a rule's reason changed: run python -m core.reason_templates --write, then translate it in reasons.ts"


def test_every_rule_function_gives_templates():
    data = reason_templates.extract()
    for name, entry in data["functions"].items():
        assert entry["templates"], f"no reason template found in {name}"
    # a known reason of each kind is there (the extraction did not lose them)
    flat = {t for e in data["functions"].values() for t in e["templates"]}
    for expected in ("'flaw with no AI mechanism named in the text'", "f'{why} -> {cls}{extra}'",
                     "f'{ai} with {wc}'", "'no explicit AI term'"):
        assert expected in flat
    assert "'weak_term_only:' + ','.join(weak)" in flat
    assert "'malicious component'" not in flat   # a startswith() argument, not a reason
