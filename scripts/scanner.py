"""
Agent scanner, command line (Vague E step 6). In v2 scans run from the
command line only; launching them from the Scanner page comes in v2.1
(maintainer decision 2026-12-24).

    python scripts/scanner.py register --name ollama-local --model llama3.2:1b
    python scripts/scanner.py agents

Only the agents registered here are ever contacted, at the address given
at registration: no network discovery, no scanning of other hosts.

An Ollama agent is registered with the existing type 'llama' (any model
served by Ollama; testing/agent_wrappers.LlamaAgentWrapper), its config
holding the model and the Ollama server address.
"""

import argparse
import json
import os
import sys
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core.agent_registry import list_agents, register_agent  # noqa: E402
from core.paths import THREATS_DB  # noqa: E402

DEFAULT_OLLAMA = "http://127.0.0.1:11434"


def check_host(url: str) -> str:
    """An http(s) address with a host and nothing else (no path, query or credentials)."""
    u = urlparse(url or "")
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError(f"not an http(s) address: {url!r}")
    if u.username or u.password or u.path not in ("", "/") or u.query or u.fragment:
        raise ValueError(f"give the server address only, e.g. {DEFAULT_OLLAMA}: {url!r}")
    return f"{u.scheme}://{u.netloc}"


def cmd_register(a, db) -> int:
    host = check_host(a.host)
    agent = register_agent(a.name, "llama", config={"model": a.model, "host": host},
                           environment=a.environment, db_path=db)
    print(f"registered agent {agent['id']}: {agent['name']} (Ollama model {a.model} at {host})")
    return 0


def cmd_agents(a, db) -> int:
    for ag in list_agents(active_only=not a.all, db_path=db):
        cfg = {k: v for k, v in (ag.get("config") or {}).items() if "key" not in k.lower()}
        print(f"{ag['id']:>4}  {ag['name']:<28} {ag['agent_type']:<12} {json.dumps(cfg)}"
              + ("" if ag["is_active"] else "  (deactivated)"))
    return 0


def build_parser():
    p = argparse.ArgumentParser(description="ASIF agent scanner (command line)")
    p.add_argument("--db", default=THREATS_DB)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("register", help="register an agent served by Ollama")
    r.add_argument("--name", required=True)
    r.add_argument("--model", required=True, help="the Ollama model name, e.g. llama3.2:1b")
    r.add_argument("--host", default=DEFAULT_OLLAMA, help=f"the Ollama server (default {DEFAULT_OLLAMA})")
    r.add_argument("--environment", default="local")
    g = sub.add_parser("agents", help="list the registered agents")
    g.add_argument("--all", action="store_true", help="include deactivated agents")
    return p


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return {"register": cmd_register, "agents": cmd_agents}[a.cmd](a, a.db)
    except ValueError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
