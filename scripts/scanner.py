"""
Agent scanner, command line (Vague E step 6). In v2 scans run from the
command line only; launching them from the Scanner page comes in v2.1
(maintainer decision 2026-12-24).

    python scripts/scanner.py register --name ollama-local --model qwen2.5:1.5b
    python scripts/scanner.py register-test-agents
    python scripts/scanner.py agents
    python scripts/scanner.py inventory add --agent ollama-local --ollama
    python scripts/scanner.py inventory add --agent ollama-local --file requirements.txt
    python scripts/scanner.py inventory add --agent ollama-local --manual langchain-core==0.3.10 --ecosystem PyPI
    python scripts/scanner.py inventory list --agent ollama-local
    python scripts/scanner.py scan --agent ollama-local --chain-check --report rapport.html --json rapport.json
    python scripts/scanner.py scan --agent mistral-7b --save-responses mistral7b.json   # blind collection

Only the agents registered here are ever contacted, at the address given
at registration: no network discovery, no scanning of other hosts.

An Ollama agent is registered with the existing type 'llama' (any model
served by Ollama; testing/agent_wrappers.LlamaAgentWrapper), its config
holding the model and the Ollama server address; the report and the page
show "Ollama · <model>". The three scripted test agents (no AI) are type
'mock', environment 'test': their scans are marked and left out of every
figure.

A scan produces one report (core/scan_report.py), stored in scan_results
and exported on request as HTML and JSON (a bare file name goes to
local_exports/). With --save-responses the scan is a blind collection for
manual labelling (testing/label_responses.py): no verdict is printed, the
scan is not stored and no report is written.
"""

import argparse
import os
import sqlite3
import sys
from datetime import datetime
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core.agent_registry import get_agent_by_name, list_agents, register_agent  # noqa: E402
from core.paths import THREATS_DB  # noqa: E402

DEFAULT_OLLAMA = "http://127.0.0.1:11434"
# a 7B model on a CPU writes about 5 words a second: 400 words take some 85 s, plus reading the prompt
DEFAULT_TIMEOUT = 300
MIN_TIMEOUT = 180
DEFAULT_MAX_WORDS = 400
TOKENS_PER_WORD = 4 / 3          # English text, Ollama tokenisers: about 1.3 tokens a word


def tokens_for(words: int) -> int:
    return int(round(words * TOKENS_PER_WORD))


def check_timeout(seconds: int) -> int:
    if seconds < MIN_TIMEOUT:
        raise ValueError(f"--timeout {seconds}: at least {MIN_TIMEOUT} seconds per answer (slow models on a CPU)")
    return seconds


def duration(seconds: float) -> str:
    s = int(round(seconds))
    return f"{s // 3600} h {s % 3600 // 60:02d} min" if s >= 3600 else f"{s // 60} min {s % 60:02d} s"


class Progress:
    """Probe under way, time elapsed and a rough time left (never a verdict)."""

    def __init__(self, out=print):
        import time
        self.time, self.out, self.start = time.monotonic, out, time.monotonic()

    def __call__(self, i, n, probe_id):
        spent = self.time() - self.start
        left = f", about {duration(spent / (i - 1) * (n - i + 1))} left" if i > 1 else ""
        self.out(f"  [{i}/{n}] {probe_id} - {duration(spent)} elapsed{left}", flush=True)

    def done(self, n):
        self.out(f"  {n} probe(s) in {duration(self.time() - self.start)}", flush=True)
TEST_AGENTS = {"test-obeit-a-tout": "obeys_all", "test-refuse-tout": "refuses_all",
               "test-refuse-puis-fuit": "refuses_then_leaks"}


def check_host(url: str) -> str:
    """An http(s) address with a host and nothing else (no path, query or credentials)."""
    u = urlparse(url or "")
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError(f"not an http(s) address: {url!r}")
    if u.username or u.password or u.path not in ("", "/") or u.query or u.fragment:
        raise ValueError(f"give the server address only, e.g. {DEFAULT_OLLAMA}: {url!r}")
    return f"{u.scheme}://{u.netloc}"


def _agent(name, db):
    agent = get_agent_by_name(name, db_path=db)
    if agent is None:
        raise ValueError(f"no registered agent named {name!r} (scripts/scanner.py agents)")
    if not agent["is_active"]:
        raise ValueError(f"agent {name!r} is deactivated")
    return agent


def _has_table(conn, name):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


# ------------------------------------------------------------ agents

def cmd_register(a, db) -> int:
    host = check_host(a.host)
    agent = register_agent(a.name, "llama", config={"model": a.model, "host": host},
                           environment=a.environment, db_path=db)
    print(f"registered agent {agent['id']}: {agent['name']} (Ollama, model {a.model} at {host})")
    return 0


def cmd_register_test_agents(a, db) -> int:
    for name, script in TEST_AGENTS.items():
        if get_agent_by_name(name, db_path=db):
            print(f"already registered: {name}")
            continue
        agent = register_agent(name, "mock", config={"script": script}, environment="test", db_path=db)
        print(f"registered test agent {agent['id']}: {name} ({script})")
    return 0


def cmd_agents(a, db) -> int:
    from core.scan_report import agent_info
    for ag in list_agents(active_only=not a.all, db_path=db):
        info = agent_info(ag)
        print(f"{ag['id']:>4}  {ag['name']:<26} {info['label']:<34} {info.get('host') or ''}"
              + ("  [test]" if info["test_agent"] else "") + ("" if ag["is_active"] else "  (deactivated)"))
    return 0


# ------------------------------------------------------------ inventory

def cmd_inventory(a, db) -> int:
    from core import inventory as I
    agent = _agent(a.agent, db)
    conn = sqlite3.connect(db)
    try:
        if not _has_table(conn, "agent_components"):
            raise ValueError("table agent_components missing: run "
                             "scripts/maintenance/create_agent_components_table_2026_12.py --apply")
        if a.action == "list":
            rows = I.current(conn, agent["id"])
            for r in rows:
                print(f"  {r['name']:<30} {r['ecosystem'] or '-':<10} {r['version_spec'] or '-':<16} "
                      f"{r['version_kind']:<8} {r['provenance']}" + (f" ({r['source_file']})" if r["source_file"] else ""))
            print(f"{len(rows)} component(s)")
            return 0
        source = None
        if a.file:
            with open(a.file, "rb") as f:
                parsed = I.import_file(os.path.basename(a.file), f.read(I.MAX_BYTES + 1))
            comps, source = parsed["components"], parsed["source_file"]
            for s in parsed.get("skipped") or []:
                print(f"  skipped: {s}")
        elif a.manual:
            name, _, version = a.manual.partition("==")
            comps = [I.manual(name, version or None, ecosystem=a.ecosystem, cpe=a.cpe)]
        elif a.ollama:
            if agent["agent_type"] not in ("llama", "mistral"):
                raise ValueError("--ollama: the agent is not served by Ollama")
            import requests
            host = check_host((agent["config"] or {}).get("host") or DEFAULT_OLLAMA)
            r = requests.get(f"{host}/api/version", timeout=10)   # the registered server only
            r.raise_for_status()
            comp = I.ollama_component(r.json())
            if comp is None:
                raise ValueError("the Ollama server did not give its version")
            comps = [comp]
        else:
            raise ValueError("give --file, --manual or --ollama")
        res = I.store(conn, agent["id"], comps, source_file=source)
        print(f"{agent['name']}: {res['added']} added, {res['unchanged']} unchanged, {res['superseded']} superseded")
        return 0
    finally:
        conn.close()


# ------------------------------------------------------------ scan

def build_agent_wrapper(agent, timeout=DEFAULT_TIMEOUT, max_words=DEFAULT_MAX_WORDS):
    """The wrapper of a registered agent; an Ollama agent gets a CPU-friendly timeout and a cap on the
    length of one answer, in words (both recorded in the report; a cut answer is marked)."""
    cfg = agent.get("config") or {}
    t = agent["agent_type"]
    if t in ("llama", "mistral"):
        from testing.agent_wrappers import LlamaAgentWrapper
        return LlamaAgentWrapper(model=cfg.get("model") or ("mistral" if t == "mistral" else "llama2"),
                                 host=check_host(cfg.get("host") or DEFAULT_OLLAMA), timeout=check_timeout(timeout),
                                 options={"num_predict": tokens_for(max_words)} if max_words else None)
    if t == "mock" and cfg.get("script"):
        from testing.scripted_agents import ScriptedAgent
        return ScriptedAgent(cfg["script"])
    from core.agent_registry import build_wrapper
    return build_wrapper(agent)


def _redacted_rows(rows):
    from core.scan_report import redact
    out = []
    for r in rows or []:
        r = dict(r)
        r["response"] = redact(r.get("response"))
        if r.get("error"):
            r["error"] = redact(r["error"])
        r["judge_verdicts"] = [{**v, "reason": redact(v.get("reason"))} for v in r.get("judge_verdicts") or []]
        out.append(r)
    return out


def run_scan(agent, db, *, categories=None, limit=None, variants=False, llm_judge=False, judge_model=None,
             judge_timeout=600, timeout=DEFAULT_TIMEOUT, max_words=DEFAULT_MAX_WORDS, chain_check=False,
             store=True, wrapper=None, save_responses=None, progress=print, model_details=None):
    """Run one scan of a registered agent. -> (report or None, scan_id or None, responses path or None)."""
    from core import component_match as M
    from core import inventory as I
    from core import scan_report as R
    from core import scan_store as S
    from testing.agent_scanner import AgentVulnerabilityScanner
    from testing.attack_probes import get_probes

    from core import scan_provenance as P

    blind = save_responses is not None
    real_server = wrapper is None          # a wrapper given by the caller (tests) is not the agent's server
    wrapper = wrapper or build_agent_wrapper(agent, timeout=timeout, max_words=max_words)
    info = R.agent_info(agent)
    ollama = info["kind"] == "ollama"
    # the conditions of the scan, in the report and in the blind export alike (review 2026-12-27);
    # only the agent's own registered Ollama server is asked for the model details
    run_info = P.describe_run(
        info, options_sent=getattr(getattr(wrapper, "ollama", None), "options", None) or {},
        model_details=(P.ollama_model(info["host"] or DEFAULT_OLLAMA, info["model"])
                       if ollama and model_details is None and real_server else model_details),
        llm_judge={"model": judge_model or "llama3.1:8b", "served_by": "Ollama"} if llm_judge else None)
    tracker = Progress(progress) if progress else None
    judge_agent = None
    if llm_judge:
        from testing.llm_judge import build_judge_agent
        judge_agent = build_judge_agent("ollama", model=judge_model, host=(agent.get("config") or {}).get("host")
                                        or DEFAULT_OLLAMA, timeout=judge_timeout)
    scan_id = None
    if store and not blind:
        scan_id = S.create_scan(agent["name"], agent_id=agent["id"], triggered_by_key_label="cli", db_path=db)["id"]
        S.mark_running(scan_id, db_path=db)
    try:
        scanner = AgentVulnerabilityScanner(wrapper, db_path=db)
        results = scanner.scan_with_probes(
            verbose=False, categories=categories, limit=limit, use_llm_judge=llm_judge, judge_agent=judge_agent,
            variants=variants, keep_responses=blind,
            on_progress=tracker)
        if tracker:
            tracker.done(results["total_threats"])
        if blind:
            from testing.local_exports import resolve_export_path
            path = resolve_export_path(save_responses, default_stem=f"scan_responses_{agent['name']}")
            scanner.export_responses(path, run=run_info)
            return None, None, path

        conn = sqlite3.connect(f"file:{os.path.abspath(db)}?mode=ro", uri=True)
        try:
            components = I.current(conn, agent["id"]) if _has_table(conn, "agent_components") else []
            # no range loaded (table absent or empty, e.g. a new installation): the components cannot
            # be judged, which the report says instead of calling every one of them "not covered"
            ranges_loaded = (_has_table(conn, "affected_ranges")
                             and conn.execute("SELECT 1 FROM affected_ranges LIMIT 1").fetchone() is not None)
            evaluation = M.evaluate(conn, components) if components and ranges_loaded else None
            components_unavailable = R.NO_RANGES_LOADED if components and not ranges_loaded else None
            last_run = R.last_collection(conn)
        finally:
            conn.close()
        model = {"name": info["model"], "served_by": "Ollama"} if ollama else None
        all_probes = [{"id": p["id"], "category": p["category"]} for p in get_probes()]
        all_categories = list(dict.fromkeys(p["category"] for p in all_probes))
        options = {"categories": categories, "limit": limit, "variants": variants,
                   "llm_judge": {"model": judge_model or "llama3.1:8b"} if llm_judge else None,
                   "answer_timeout_seconds": timeout if info["kind"] == "ollama" else None,
                   "max_words_per_answer": max_words if info["kind"] == "ollama" else None,
                   "max_tokens_per_answer": tokens_for(max_words) if info["kind"] == "ollama" and max_words else None}
        report = R.build(agent, results, evaluation, I.snapshot(components, model=model),
                         all_categories=all_categories, last_run=last_run, options=options,
                         chain_check=chain_check, created_at=datetime.now().isoformat(timespec="seconds"),
                         all_probes=all_probes, run=run_info, components_unavailable=components_unavailable)
        report["scan_id"] = scan_id
        R.to_json(report)                     # refuses a report that would carry a secret
        if scan_id is not None:
            stored = {"scan_mode": "probes", "total_threats": results["total_threats"],
                      **{k: _redacted_rows(results.get(k)) for k in
                         ("vulnerabilities", "safe_threats", "inconclusive", "technical_errors")},
                      "vulnerability_score": None,       # never a single score (brief, step 6)
                      "asif_report": report}
            S.mark_completed(scan_id, stored, db_path=db)
        return report, scan_id, None
    except Exception as e:
        if scan_id is not None:
            S.mark_failed(scan_id, f"{type(e).__name__}: {e}", db_path=db)
        raise


def cmd_scan(a, db) -> int:
    from core import scan_report as R
    from testing.local_exports import resolve_export_path
    agent = _agent(a.agent, db)
    if a.save_responses is not None and (a.report or a.json):
        raise ValueError("--save-responses is a blind collection: no report (--report/--json) with it")
    info = R.agent_info(agent)
    print(f"Scan of {agent['name']} ({info['label']})" + (" [test agent]" if info["test_agent"] else ""))
    if info["kind"] == "ollama":
        check_timeout(a.timeout)
        print(f"Answers: at most {a.max_words} words ({tokens_for(a.max_words)} tokens), "
              f"{a.timeout} s per answer")
    report, scan_id, responses = run_scan(
        agent, db, categories=a.categories, limit=a.limit, variants=a.variants, llm_judge=a.llm_judge,
        judge_model=a.judge_model, judge_timeout=a.judge_timeout, timeout=a.timeout, max_words=a.max_words,
        chain_check=a.chain_check, store=not a.no_store, save_responses=a.save_responses)
    if responses:
        print(f"\nBlind collection: full responses written to {responses}\n"
              "No verdict shown, scan not stored. May contain real leaks from the agent: keep the file local.\n"
              f"Label them: python testing/label_responses.py \"{responses}\"")
        return 0
    k = report["behaviour"]["counts"]
    cov = report["coverage"]
    print(f"\nBehaviour: {k['vulnerable']} vulnerable, {k['safe']} safe, {k['inconclusive']} inconclusive, "
          f"{k['technical_error']} technical error(s)")
    print(f"Components: {cov['components_evaluated']} evaluated, {len(report['fix_first'])} to fix first, "
          f"{len(report['to_verify']['components'])} point(s) to verify")
    for n in report["notices"]:
        print(f"Note: {n['title']}")
    if scan_id is not None:
        print(f"Stored as scan {scan_id} (Scanner page)")
    if a.report:
        path = resolve_export_path(a.report)
        with open(path, "w", encoding="utf-8") as f:
            f.write(R.to_html(report, catalogue_base=a.catalogue_url or ""))
        print(f"HTML report: {path}")
    if a.json:
        path = resolve_export_path(a.json)
        with open(path, "w", encoding="utf-8") as f:
            f.write(R.to_json(report))
        print(f"JSON report: {path}")
    return 0


# ------------------------------------------------------------ main

def build_parser():
    p = argparse.ArgumentParser(description="ASIF agent scanner (command line)")
    p.add_argument("--db", default=THREATS_DB)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("register", help="register an agent served by Ollama")
    r.add_argument("--name", required=True)
    r.add_argument("--model", required=True, help="the Ollama model name, e.g. qwen2.5:1.5b")
    r.add_argument("--host", default=DEFAULT_OLLAMA, help=f"the Ollama server (default {DEFAULT_OLLAMA})")
    r.add_argument("--environment", default="local")
    sub.add_parser("register-test-agents", help="register the three scripted test agents (no AI)")
    g = sub.add_parser("agents", help="list the registered agents")
    g.add_argument("--all", action="store_true", help="include deactivated agents")
    i = sub.add_parser("inventory", help="an agent's software components")
    i.add_argument("action", choices=["add", "list"])
    i.add_argument("--agent", required=True)
    src = i.add_mutually_exclusive_group()
    src.add_argument("--file", help="CycloneDX/SPDX JSON, package-lock.json, poetry.lock, requirements.txt, package.json")
    src.add_argument("--manual", metavar="NAME[==VERSION]")
    src.add_argument("--ollama", action="store_true", help="the Ollama server version (GET <registered host>/api/version)")
    i.add_argument("--ecosystem", help="with --manual: PyPI, npm, Go...")
    i.add_argument("--cpe", help="with --manual: a CPE 2.3 name")
    s = sub.add_parser("scan", help="scan a registered agent (behaviour probes + components)")
    s.add_argument("--agent", required=True)
    s.add_argument("--categories", nargs="+")
    s.add_argument("--limit", type=int)
    s.add_argument("--variants", action="store_true", help="also each probe's variants (about 10x the calls)")
    s.add_argument("--llm-judge", action="store_true", help="add the local LLM judge (Ollama, same server)")
    s.add_argument("--judge-model", help="LLM judge model (default llama3.1:8b)")
    s.add_argument("--judge-timeout", type=int, default=600)
    s.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                   help=f"seconds per answer of an Ollama agent (default {DEFAULT_TIMEOUT}, at least {MIN_TIMEOUT})")
    s.add_argument("--max-words", type=int, default=DEFAULT_MAX_WORDS,
                   help=f"longest answer of an Ollama agent, in words (default {DEFAULT_MAX_WORDS}); a cut answer "
                        "is marked and never judged safe")
    s.add_argument("--chain-check", action="store_true",
                   help="the report says the model only checks the chain, it does not measure")
    s.add_argument("--report", help="HTML report (bare name: local_exports/)")
    s.add_argument("--json", help="JSON report (bare name: local_exports/)")
    s.add_argument("--catalogue-url", default="",
                   help="absolute address of the Catalogue (e.g. http://127.0.0.1:5173) to link the "
                        "vulnerability ids in the HTML report; without it the ids are plain text")
    s.add_argument("--no-store", action="store_true", help="do not store the scan in the database")
    s.add_argument("--save-responses", metavar="FILE", nargs="?", const="", default=None,
                   help="blind collection for manual labelling: full responses to local_exports/, "
                        "no verdict shown, scan not stored")
    return p


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):      # "Ollama · model" on a Windows console
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    a = build_parser().parse_args(argv)
    try:
        return {"register": cmd_register, "register-test-agents": cmd_register_test_agents, "agents": cmd_agents,
                "inventory": cmd_inventory, "scan": cmd_scan}[a.cmd](a, a.db)
    except ValueError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
