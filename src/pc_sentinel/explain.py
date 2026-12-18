"""Optional: ask a local model to explain the alerts in plain words.

Works with any OpenAI-compatible chat endpoint. The default is Ollama on
127.0.0.1, so the PC's details stay on the PC. If the model is slow, down
or says something odd, the alert goes out without it: an explanation is a
nice extra, never a reason to miss an alert.
"""
from __future__ import annotations

import json
import urllib.request

from .config import Config
from .models import Finding

SYSTEM_PROMPT = (
    "You help a non-expert understand a problem on their Windows PC. "
    "You get the facts a monitoring tool collected, most urgent first. In at most 3 short sentences: "
    "start with the most urgent fact, say what it likely means, and give the single safest next step. "
    "Mention the other facts only briefly. Words like 'SettingsModifier' or 'Trojan' are threat names, "
    "not programs on the PC. "
    "Use only the facts given; if they are not enough to tell, say so. "
    "Never suggest disabling security features, running downloaded scripts, or deleting system files."
)


def facts(alerts: list[Finding]) -> str:
    lines = []
    for f in sorted(alerts, key=lambda f: -f.severity):
        lines.append(f"- [{f.severity.label}] {f.title}. {f.detail}".strip())
    return "\n".join(lines)


def explain(alerts: list[Finding], cfg: Config, opener=urllib.request.urlopen) -> str:
    if not cfg.ai.enabled or not alerts:
        return ""
    payload = {
        "model": cfg.ai.model,
        "temperature": 0.2,
        "max_tokens": 300,
        "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                     {"role": "user", "content": "Facts:\n" + facts(alerts)}],
        # Reasoning models (Qwen3, DeepSeek-R1, ...) otherwise spend the whole
        # budget "thinking" and return no answer. llama.cpp and vLLM read
        # chat_template_kwargs; Ollama reads think. Other servers ignore both.
        "chat_template_kwargs": {"enable_thinking": False},
        "think": False,
    }
    headers = {"Content-Type": "application/json"}
    key = cfg.secret(cfg.ai.key_env)
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(cfg.ai.endpoint, data=json.dumps(payload).encode("utf-8"),
                                 headers=headers, method="POST")
    try:
        with opener(req, timeout=cfg.ai.timeout_seconds) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        text = data["choices"][0]["message"]["content"]
    except Exception:
        return ""
    return clean(text)


def clean(text: str) -> str:
    # small reasoning models sometimes leak <think> blocks; drop them
    while "<think>" in text and "</think>" in text:
        start, end = text.index("<think>"), text.index("</think>") + len("</think>")
        text = text[:start] + text[end:]
    text = " ".join(text.split())
    return text[:600]
