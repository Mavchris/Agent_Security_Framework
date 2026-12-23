"""
Every reason template the classification rules can write, read from their
source code (no rule is run).

The rules store their reasons as English text built from templates
(core.classification_rules, core.agent_rules, core.relevance) and the default
view names its exclusions with fixed labels (core.views). The catalogue shows
those reasons in French, one sentence pattern per template
(web/src/lib/reasons.ts). This module lists the templates so that a rule
cannot gain a reason the page does not know:

- web/src/lib/reason_templates.json holds the list (generated here);
- tests/test_reason_templates.py fails when the rules no longer match it;
- web/src/lib/reasons.test.ts fails when a template in it has no French
  sentence pattern, or when a pattern covers a template that no longer exists.

    python -m core.reason_templates --write     # after changing a rule's reason

A template is the source text of a string literal or f-string written as a
reason: a phrase (words and a space, or an arrow) or a code followed by
values ("weak_term_only:" + ...), not an argument of a regex, a join or a
comparison, not a docstring.
"""

import ast
import inspect
import json
import os
import re
import sys
from typing import Dict, List

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JSON_PATH = os.path.join(ROOT, "web", "src", "lib", "reason_templates.json")

# function -> where its reasons end up
FUNCTIONS = {
    "core.classification_rules.classify": "classification_reason",
    "core.classification_rules.classify_weakness": "weakness",
    "core.classification_rules._atlas_category": "ai",
    "core.classification_rules.classify_ai": "ai",
    "core.agent_rules.is_agent_row": "agent",
    "core.agent_rules.classify_asi": "asi",
    "core.relevance.assess_relevance": "relevance",
}


def _skipped(node: ast.AST, parents: Dict[ast.AST, ast.AST]) -> bool:
    """Strings that are not reasons: regex, join separators, comparisons, docstrings."""
    p = parents.get(node)
    if isinstance(p, ast.JoinedStr):      # literal parts inside an f-string
        return True
    if isinstance(p, ast.FormattedValue):
        return True
    if isinstance(p, ast.Expr):              # docstring
        return True
    if isinstance(p, ast.Call):
        f = p.func
        if isinstance(f, ast.Attribute) and (f.attr in ("join", "startswith", "endswith") or
                                             (isinstance(f.value, ast.Name) and f.value.id == "re")):
            return True
    if isinstance(p, ast.Attribute) and p.attr == "join":
        return True
    if isinstance(p, ast.Compare):
        return True
    if isinstance(p, ast.Subscript):          # dict key / index
        return True
    return False


def _phrases(func) -> List[str]:
    tree = ast.parse(inspect.getsource(func).lstrip())
    parents = {c: n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            if _skipped(node, parents):
                continue
            text = ast.unparse(node)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _skipped(node, parents):
                continue
            text = repr(node.value)
        else:
            continue
        literal = "".join(v.value for v in getattr(node, "values", [node])
                          if isinstance(v, ast.Constant) and isinstance(v.value, str))
        if (" " in literal and re.search(r"[A-Za-z]", literal)) or "->" in literal:
            out.add(text)
        elif isinstance(node, ast.Constant) and re.fullmatch(r"\w+:", node.value):
            # a code followed by values, e.g. "weak_term_only:" + ",".join(weak)
            p = parents.get(node)
            if isinstance(p, ast.BinOp) and p.left is node:
                out.add(ast.unparse(p))
    return sorted(out)


def _resolve(dotted: str):
    mod, name = dotted.rsplit(".", 1)
    __import__(mod)
    return getattr(sys.modules[mod], name)


def extract() -> Dict:
    from core.agent_rules import AGENT_SIGNALS, AUTO_EXEC_SIGNAL
    from core.relevance import TRUSTED_AI_SOURCES
    from core.views import EXCLUSION_LABELS
    templates = {f"{dotted}": {"field": field, "templates": _phrases(_resolve(dotted))}
                 for dotted, field in FUNCTIONS.items()}
    # Fixed texts that the templates insert (translated as wholes)
    values = {"agent_signal": sorted([*AGENT_SIGNALS, AUTO_EXEC_SIGNAL]),
              "trusted_source": sorted(TRUSTED_AI_SOURCES.values()),
              "exclusion": sorted(EXCLUSION_LABELS.values())}
    return {"generated_by": "python -m core.reason_templates --write",
            "functions": templates, "values": values}


def dumps(data: Dict) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    text = dumps(extract())
    if "--write" in argv:
        with open(JSON_PATH, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print(f"written: {JSON_PATH}")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
