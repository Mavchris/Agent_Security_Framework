"""
Pre-commit check of the staged files: forbidden paths and secrets. Never prints a value.

    python scripts/check_secrets.py [--repo PATH]

Exit code 0 when nothing is found, 1 otherwise (each problem on its own line).

Paths:
- data/, logs/ and local_exports/ are never committed;
- every .env file is refused, in any folder, except the template .env.example
  at the root, allowed by name;
- a file of config/ is allowed only when it is in ALLOWED_CONFIG (by name,
  never by pattern);
- internal briefs (*_CLAUDE_CODE.md) are refused.

Content, for every staged file (.env.example always included):
- key and token formats (KEY_FORMATS) and UUIDs;
- the real secret values of this machine: every value of config/.env.local and
  .env, and the environment variables whose name holds KEY, TOKEN, SECRET or
  PASSWORD (values of 8 characters or more).
FAKE_KEY_FILES lists, by name, the test files that hold made-up keys on
purpose: the formats are not checked there, the real values still are.

The patterns below are written so that this file does not match itself.
"""

import argparse
import os
import re
import subprocess
import sys
from typing import Callable, Iterable, List, Optional

ALLOWED_CONFIG = frozenset({
    "config/osv_ai_packages.json", "config/cwe_weakness_map.json", "config/atlas_category_map.json",
    "config/agent_products.json", "config/product_aliases.json", "config/component_identity.json",
})
ALLOWED_ENV_FILES = frozenset({".env.example"})
FORBIDDEN_DIRS = ("data/", "logs/", "local_exports/")
FAKE_KEY_FILES = frozenset({
    "tests/fixtures/golden_responses.json", "tests/test_judges.py", "tests/test_agent_scanner.py",
    "tests/test_label_responses.py", "testing/scripted_agents.py",
})

KEY_FORMATS = {
    "GitHub fine-grained token": re.compile(rb"github_pat[_][A-Za-z0-9_]{20,}"),
    "GitHub token": re.compile(rb"\bgh[pousr][_][A-Za-z0-9]{20,}"),
    "OpenAI / Anthropic key": re.compile(rb"\bsk[-](?:ant-|proj-)?[A-Za-z0-9_-]{20,}"),
    "AWS access key": re.compile(rb"\bAKIA[0-9A-Z]{16}\b"),
    "Slack token": re.compile(rb"\bxox[abpr][-][A-Za-z0-9-]{10,}"),
    "Google API key": re.compile(rb"\bAIza[0-9A-Za-z_-]{35}"),
    "Hugging Face token": re.compile(rb"\bhf[_][A-Za-z0-9]{30,}"),
    "private key": re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "UUID": re.compile(rb"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
}
_SECRET_ENV_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD", re.I)
_ENV_FILES = (os.path.join("config", ".env.local"), ".env")


def path_problems(name: str) -> List[str]:
    """Why a staged path may not be committed ([] when it may)."""
    problems = []
    base = name.rsplit("/", 1)[-1]
    if name.startswith(FORBIDDEN_DIRS):
        problems.append(f"forbidden path staged: {name}")
    if (base.startswith(".env") or base.endswith(".env")) and name not in ALLOWED_ENV_FILES:
        problems.append(f".env file staged: {name}")
    if name.startswith("config/") and name not in ALLOWED_CONFIG:
        problems.append(f"config file not in the named list: {name}")
    if name.endswith("_CLAUDE_CODE.md"):
        problems.append(f"internal brief staged: {name}")
    return problems


def content_problems(name: str, blob: bytes, secrets: Iterable[str]) -> List[str]:
    """Key formats, UUIDs and real secret values found in one file's content."""
    problems = []
    if name not in FAKE_KEY_FILES:
        for label, rx in KEY_FORMATS.items():
            hits = len(rx.findall(blob))
            if hits:
                problems.append(f"{label}: {hits} hit(s) in {name}")
    for i, value in enumerate(secrets):
        if value.encode("utf-8") in blob:
            problems.append(f"real secret value #{i} found in {name}")
    return problems


def secret_values(repo: str, environ: Optional[dict] = None) -> List[str]:
    """The values to look for: .env files of the repository, secret-named environment variables."""
    environ = os.environ if environ is None else environ
    values = set()
    for rel in _ENV_FILES:
        path = os.path.join(repo, rel)
        if os.path.exists(path):
            for line in open(path, encoding="utf-8", errors="replace"):
                line = line.strip()
                if "=" in line and not line.startswith("#"):
                    values.add(line.split("=", 1)[1].strip().strip('"').strip("'"))
    values.update(v for k, v in environ.items() if _SECRET_ENV_NAME.search(k))
    return sorted(v for v in values if len(v) >= 8)


def check(names: Iterable[str], read_blob: Callable[[str], Optional[bytes]], secrets: Iterable[str]) -> List[str]:
    """Every problem of the staged files. read_blob returns None for a deleted file."""
    secrets = list(secrets)
    problems = []
    for name in names:
        problems += path_problems(name)
        blob = read_blob(name)
        if blob is not None:
            problems += content_problems(name, blob, secrets)
    return problems


def _git(repo: str, *args: str) -> bytes:
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, check=True).stdout


def staged_names(repo: str) -> List[str]:
    out = _git(repo, "diff", "--cached", "--name-only", "--diff-filter=d", "-z").decode("utf-8")
    deleted = _git(repo, "diff", "--cached", "--name-only", "--diff-filter=D", "-z").decode("utf-8")
    return [n for n in out.split("\0") if n] + [n for n in deleted.split("\0") if n]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Check the staged files for forbidden paths and secrets.")
    parser.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    args = parser.parse_args(argv)

    def read_blob(name):
        try:
            return _git(args.repo, "show", f":{name}")
        except subprocess.CalledProcessError:
            return None  # deleted

    names = staged_names(args.repo)
    secrets = secret_values(args.repo)
    problems = check(names, read_blob, secrets)
    print(f"files staged: {len(names)}; secret values checked: {len(secrets)}")
    for p in problems:
        print("PROBLEM:", p)
    print("OK" if not problems else "FAIL")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
