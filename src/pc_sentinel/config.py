"""Loads sentinel.toml. Every value has a default, so an empty file works.

Secrets (bot tokens, ntfy access tokens, AI keys) are never read from the
file. They come from environment variables so the config can be shared or
committed without leaking anything.
"""
from __future__ import annotations

import os
import secrets
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .models import Severity


@dataclass
class Thresholds:
    disk_warn_free_percent: float = 10.0
    disk_critical_free_percent: float = 4.0
    disk_min_free_gb: float = 5.0          # critical below this, whatever the percent
    memory_warn_percent: float = 90.0
    memory_critical_percent: float = 97.0
    cpu_warn_percent: float = 92.0
    defender_signature_max_age_days: int = 7
    uptime_warn_days: int = 21


@dataclass
class NtfyConfig:
    enabled: bool = False
    server: str = "https://ntfy.sh"
    topic: str = ""
    min_severity: Severity = Severity.WARNING
    token_env: str = "SENTINEL_NTFY_TOKEN"   # optional, for protected topics


@dataclass
class TelegramConfig:
    enabled: bool = False
    chat_id: str = ""
    min_severity: Severity = Severity.WARNING
    token_env: str = "SENTINEL_TELEGRAM_TOKEN"


@dataclass
class DesktopConfig:
    enabled: bool = True
    min_severity: Severity = Severity.WARNING


@dataclass
class AiConfig:
    """Optional plain-language explanation from a local model.

    Any OpenAI-compatible chat endpoint works: Ollama, llama.cpp's
    llama-server, LM Studio. The default points at Ollama on this machine,
    so nothing leaves the PC unless you change it.
    """
    enabled: bool = False
    endpoint: str = "http://127.0.0.1:11434/v1/chat/completions"
    model: str = "qwen3:1.7b"
    timeout_seconds: float = 40.0
    key_env: str = "SENTINEL_AI_KEY"


@dataclass
class ScamConfig:
    """Remote-access scam alarm (see scam.py)."""
    enabled: bool = True
    trusted_tools: list[str] = field(default_factory=list)   # e.g. ["TeamViewer"] if you use it yourself
    money_keywords: list[str] = field(default_factory=list)  # extra bank/payment names to watch for
    popup: bool = True                                        # warning on the PC screen when it's critical
    language: str = "both"                                    # "en", "ar" or "both"


@dataclass
class Config:
    interval_seconds: int = 120
    fast_interval_seconds: int = 15        # the scam alarm runs this often
    sustain_cycles: int = 3                # a sustained condition must repeat this many cycles
    cooldown_minutes: int = 120            # don't repeat the same alert sooner than this
    notify_resolved: bool = True
    disabled_checks: list[str] = field(default_factory=list)
    state_path: Path = Path("sentinel-state.json")
    log_path: Path = Path("sentinel.log")
    thresholds: Thresholds = field(default_factory=Thresholds)
    ntfy: NtfyConfig = field(default_factory=NtfyConfig)
    telegram: TelegramConfig = field(default_factory=TelegramConfig)
    desktop: DesktopConfig = field(default_factory=DesktopConfig)
    ai: AiConfig = field(default_factory=AiConfig)
    scam: ScamConfig = field(default_factory=ScamConfig)

    def secret(self, env_name: str) -> str:
        return os.environ.get(env_name, "").strip()


def _apply(target, values: dict, where: str) -> None:
    for name, value in values.items():
        if not hasattr(target, name):
            raise ValueError(f"unknown setting {where}{name}")
        current = getattr(target, name)
        if isinstance(current, Severity):
            value = Severity.parse(value)
        elif isinstance(current, Path):
            value = Path(value)
        elif isinstance(current, bool):
            if not isinstance(value, bool):
                raise ValueError(f"{where}{name} must be true or false")
        elif isinstance(current, (int, float)) and not isinstance(value, (int, float)):
            raise ValueError(f"{where}{name} must be a number")
        setattr(target, name, value)


SECTIONS = ("thresholds", "ntfy", "telegram", "desktop", "ai", "scam")


def load(path: Path | None) -> Config:
    cfg = Config()
    if path is None or not path.exists():
        return cfg
    # Notepad and PowerShell 5 like to save UTF-8 with a BOM, which TOML forbids
    text = path.read_bytes().decode("utf-8-sig")
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"{path}: {e}") from None
    top = {k: v for k, v in raw.items() if k not in SECTIONS}
    _apply(cfg, top, "")
    for section in SECTIONS:
        if section in raw:
            _apply(getattr(cfg, section), raw[section], f"{section}.")
    if cfg.scam.language not in ("en", "ar", "both"):
        raise ValueError('scam.language must be "en", "ar" or "both"')
    # relative paths are relative to the config file, not wherever you ran it from
    base = path.parent
    if not cfg.state_path.is_absolute():
        cfg.state_path = base / cfg.state_path
    if not cfg.log_path.is_absolute():
        cfg.log_path = base / cfg.log_path
    return cfg


def new_topic() -> str:
    """ntfy topics are public to anyone who knows the name, so make it unguessable."""
    return "pc-sentinel-" + secrets.token_urlsafe(12).replace("_", "x").replace("-", "y").lower()


TEMPLATE = """\
# PC Sentinel settings. Every line is optional; delete what you don't need.

interval_seconds = 120      # how often the checks run
sustain_cycles = 3          # high CPU/RAM or a frozen app must last this many cycles
cooldown_minutes = 120      # the same problem is not repeated sooner than this
notify_resolved = true      # tell me when a problem clears
disabled_checks = []        # e.g. ["uptime", "reboot"]

[thresholds]
disk_warn_free_percent = 10
disk_critical_free_percent = 4
memory_warn_percent = 90
cpu_warn_percent = 92

[ntfy]
# Free push notifications: install the ntfy app on your phone and
# subscribe to this topic. Anyone who knows the topic name can read it,
# so keep it to yourself.
enabled = true
topic = "{topic}"
min_severity = "warning"

[telegram]
# Create a bot with @BotFather, put the token in the SENTINEL_TELEGRAM_TOKEN
# environment variable (never in this file) and your chat id here.
enabled = false
chat_id = ""

[desktop]
enabled = true

[scam]
# Remote-access scam alarm: warns when AnyDesk, TeamViewer, Quick Assist & co.
# are controlling this PC, and raises the alarm (phone + a warning on this
# screen) if a bank or payment page is open at the same time.
enabled = true
trusted_tools = []          # tools you use yourself, e.g. ["TeamViewer"]
money_keywords = []         # your bank's name, if it isn't recognised
popup = true
language = "both"           # "en", "ar" (Arabic) or "both"

[ai]
# Plain-language explanation from a model running on this PC (Ollama,
# llama.cpp or LM Studio). Off by default.
enabled = false
endpoint = "http://127.0.0.1:11434/v1/chat/completions"
model = "qwen3:1.7b"
"""
