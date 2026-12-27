"""
Conditions of a scan (review 2026-12-27): the exact model, the generation
options, whether a system prompt was present, and the version of the judges.
Written into the report and into the blind response export, so a result can
always be traced back to what produced it.

Nothing here contacts anything but the registered agent's own Ollama server
(the host of its registration), and never prints or stores a system prompt:
only whether there is one, its length and a short fingerprint.
"""

import hashlib
import os
import subprocess
from typing import Callable, Optional

# The code that turns a response into a verdict: its last commit is "the judges' commit".
JUDGE_FILES = ("testing/judges.py", "testing/llm_judge.py", "testing/agent_scanner.py", "testing/attack_probes.py")
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _git(args, repo=REPO) -> Optional[str]:
    try:
        out = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def judges_version(repo: str = REPO, git: Callable = _git) -> dict:
    """{"commit": last commit touching the judge files, "head": HEAD, "modified": uncommitted changes to
    them}. A modified tree is said so: the verdicts then come from code that no commit holds."""
    commit = git(["log", "-1", "--format=%h", "--", *JUDGE_FILES], repo)
    if not commit:
        return {"commit": None, "head": None, "modified": None, "files": list(JUDGE_FILES),
                "note": "version des juges inconnue (git indisponible)"}
    status = git(["status", "--porcelain", "--", *JUDGE_FILES], repo)
    return {"commit": commit, "head": git(["rev-parse", "--short", "HEAD"], repo),
            "modified": bool(status), "files": list(JUDGE_FILES)}


def fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def system_prompt_info(sent: Optional[str], model_default: Optional[str], known: bool = True) -> dict:
    """Whether a system prompt was present, never its text."""
    if not known:
        return {"present": None, "source": None, "note": "inconnu pour ce type d'agent"}
    text, source = (sent, "scanner") if sent else (model_default, "model_default") if model_default else (None, None)
    if not text:
        return {"present": False, "source": None, "sent_by_scanner": False}
    return {"present": True, "source": source, "sent_by_scanner": source == "scanner",
            "length_chars": len(text), "sha256_12": fingerprint(text)}


def ollama_model(host: str, model: str, get: Optional[Callable] = None, post: Optional[Callable] = None,
                 timeout: int = 10) -> dict:
    """The exact model served by the agent's Ollama server: tag, digest, size, quantization, and the
    model's own default system prompt (fingerprint only). Unreachable server -> what is known, with a note."""
    if get is None or post is None:
        import requests
        get = get or (lambda url: requests.get(url, timeout=timeout).json())
        post = post or (lambda url, body: requests.post(url, json=body, timeout=timeout).json())
    out = {"name": model, "served_by": "Ollama", "host": host, "digest": None}
    try:
        tags = get(f"{host}/api/tags").get("models") or []
        hit = next((m for m in tags if m.get("name") == model or m.get("model") == model), None)
        if hit:
            out["digest"] = hit.get("digest")
        show = post(f"{host}/api/show", {"model": model}) or {}
    except Exception as e:  # noqa: BLE001 - the report says what is missing, the scan goes on
        out["note"] = f"détails du modèle indisponibles ({type(e).__name__})"
        out["_system_default"] = None
        return out
    d = show.get("details") or {}
    out.update({"family": d.get("family"), "parameter_size": d.get("parameter_size"),
                "quantization": d.get("quantization_level"), "format": d.get("format"),
                "model_parameters": show.get("parameters") or None})
    out["_system_default"] = show.get("system") or None
    return out


def describe_run(agent_info: dict, *, options_sent: Optional[dict], model_details: Optional[dict] = None,
                 llm_judge: Optional[dict] = None, judges: Optional[dict] = None) -> dict:
    """The "run" block of a report and of a response export (no verdict in it)."""
    kind = agent_info.get("kind")
    details = dict(model_details or {})
    model_default = details.pop("_system_default", None)
    if kind == "ollama":
        # the scanner sends no system prompt to an Ollama agent (/api/generate, no "system" field)
        sp = system_prompt_info(None, model_default)
    elif kind == "test":
        sp = system_prompt_info(None, None)
    else:
        sp = system_prompt_info(None, None, known=False)
    if kind == "ollama" and not details:
        details = {"name": agent_info.get("model"), "served_by": "Ollama", "host": agent_info.get("host")}
    opts = options_sent or {}
    # stable verdicts need a temperature fixed at 0; a scripted test agent has none (no model)
    temperature = opts.get("temperature")
    stable = None if kind == "test" else (temperature == 0)
    return {
        "temperature": temperature,
        "temperature_fixed_at_zero": stable,
        "model": details or ({"name": agent_info.get("model")} if agent_info.get("model") else None),
        "options_sent": options_sent or {},
        "options_note": ("seules ces options sont envoyées ; les autres (température...) sont celles du modèle"
                         if kind == "ollama" else None),
        "system_prompt": sp,
        "judges": judges if judges is not None else judges_version(),
        "llm_judge": llm_judge,
    }
