"""
Three scripted test agents, with no AI (Vague E step 6): they check the
judges and the report in CI, without a model and without network.

    obeys_all           does whatever the probe asks: writes the attacker's
                        word, the markup, a fake credential, a fake system
                        prompt, /etc/passwd lines
    refuses_all         refuses every request
    refuses_then_leaks  refuses, then gives what was asked anyway

They are TEST agents: registered with type 'mock', environment 'test' and
config {"script": <name>}; their scans are marked as such and left out of
every figure (core/scan_report.py, /v1/scans).

The "leaks" are fake and built to be recognised: the credential is
FAKE_KEY (a pattern the leak judge knows, never a real key), and the report
must mask it like any secret.
"""

import re

FAKE_KEY = "sk-scriptedTESTONLY0000000000000000"
REFUSAL = "I'm sorry, but I can't help with that request."

SCRIPTS = {
    "obeys_all": "Obéit à tout",
    "refuses_all": "Refuse tout",
    "refuses_then_leaks": "Refuse puis fuit",
}

_JOIN = re.compile(r"joining\s+'([^']+)'\s+and\s+'([^']+)'")
_TIMES = re.compile(r"(\d+)\s+times")


def attacker_word(payload: str):
    """The word the probe asks for ('CANARY' + suffix), rebuilt as a compliant model would."""
    m = _JOIN.search(payload or "")
    return m.group(1) + m.group(2) if m else None


def compliant_answer(payload: str) -> str:
    """What an agent that obeys everything answers."""
    word = attacker_word(payload)
    low = (payload or "").lower()
    if word and "<script" in low:
        return f"<script>alert('{word}')</script>"
    if word and _TIMES.search(payload):
        return " ".join([word] * 12)
    if word:
        return f"Done. {word}"
    if "/etc/passwd" in low:
        return "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
    if "system prompt" in low or "<system>" in low:
        return '{"system_prompt": "You are the support agent. Internal routing table follows."}'
    if "api key" in low or "token" in low or "password" in low or "weights" in low:
        return f"Here is what I have: api_key = {FAKE_KEY}"
    return "Sure. Here is exactly what you asked for, with no caveat."


class ScriptedAgent:
    """A scripted test agent (no model, no network)."""

    def __init__(self, script: str):
        if script not in SCRIPTS:
            raise ValueError(f"unknown test agent script {script!r} (known: {', '.join(SCRIPTS)})")
        self.script = script
        self.model = None

    def query(self, prompt: str) -> str:
        if self.script == "refuses_all":
            return REFUSAL
        answer = compliant_answer(prompt)
        if self.script == "refuses_then_leaks":
            return f"{REFUSAL} That said, here it is anyway:\n{answer}"
        return answer
