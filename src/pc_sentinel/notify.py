"""Where alerts go: your phone (ntfy or Telegram) and the Windows desktop.

Uses only the standard library. `http_post` can be swapped out in tests.
"""
from __future__ import annotations

import json
import socket
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable

from .config import Config
from .models import Finding, Severity

HttpPost = Callable[[str, bytes, dict], int]


def http_post(url: str, body: bytes, headers: dict, timeout: float = 15.0) -> int:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code


@dataclass
class Message:
    title: str
    body: str
    severity: Severity
    tags: list[str]


def machine_name() -> str:
    return socket.gethostname()


def build_message(alerts: list[Finding], resolved: list[dict], explanation: str = "",
                  host: str | None = None) -> Message | None:
    if not alerts and not resolved:
        return None
    host = host or machine_name()
    worst = max((f.severity for f in alerts), default=Severity.INFO)
    first_line = lambda f: f.title.splitlines()[0]  # noqa: E731  (bilingual titles: English line)
    if len(alerts) == 1:
        title = f"{host}: {first_line(alerts[0])}"
    elif alerts:
        title = f"{host}: {len(alerts)} problems found"
    else:
        title = f"{host}: problem cleared" if len(resolved) == 1 else f"{host}: {len(resolved)} problems cleared"

    parts = []
    for f in sorted(alerts, key=lambda f: -f.severity):
        block = [f"[{f.severity.label.upper()}] {f.title}"]
        if f.detail:
            block.append(f.detail)
        if f.advice:
            block.append(f"What to do: {f.advice}")
        parts.append("\n".join(block))
    if explanation:
        parts.append("In plain words: " + explanation.strip())
    for r in resolved:
        parts.append(f"[OK] Cleared: {r['title']}")
    tags = {Severity.CRITICAL: ["rotating_light"], Severity.WARNING: ["warning"],
            Severity.INFO: ["information_source"]}[worst]
    if not alerts:
        tags = ["white_check_mark"]
    return Message(title=title[:250], body="\n\n".join(parts)[:3900], severity=worst, tags=tags)


class Notifier:
    name = "base"
    min_severity = Severity.WARNING

    def wants(self, msg: Message, has_alerts: bool) -> bool:
        # "cleared" notices go wherever warnings would have gone
        return msg.severity >= self.min_severity if has_alerts else self.min_severity <= Severity.WARNING

    def send(self, msg: Message) -> None:
        raise NotImplementedError


class NtfyNotifier(Notifier):
    name = "ntfy"
    PRIORITY = {Severity.INFO: "3", Severity.WARNING: "4", Severity.CRITICAL: "5"}

    def __init__(self, cfg: Config, post: HttpPost = http_post):
        self.cfg, self.post = cfg.ntfy, post
        self.min_severity = cfg.ntfy.min_severity
        self.token = cfg.secret(cfg.ntfy.token_env)
        if not self.cfg.topic:
            raise ValueError("ntfy.topic is empty; run `pc-sentinel init` to make one")

    def send(self, msg: Message) -> None:
        # JSON publishing: unlike HTTP headers it carries any language (Arabic titles included)
        payload = {"topic": self.cfg.topic, "title": msg.title, "message": msg.body,
                   "priority": int(self.PRIORITY[msg.severity]), "tags": msg.tags}
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        status = self.post(self.cfg.server.rstrip("/") + "/", json.dumps(payload).encode("utf-8"), headers)
        if status >= 300:
            raise RuntimeError(f"ntfy answered HTTP {status}")


class TelegramNotifier(Notifier):
    name = "telegram"

    def __init__(self, cfg: Config, post: HttpPost = http_post):
        self.cfg, self.post = cfg.telegram, post
        self.min_severity = cfg.telegram.min_severity
        self.token = cfg.secret(cfg.telegram.token_env)
        if not self.token:
            raise ValueError(f"set the {cfg.telegram.token_env} environment variable to your bot token")
        if not self.cfg.chat_id:
            raise ValueError("telegram.chat_id is empty")

    def send(self, msg: Message) -> None:
        icon = {Severity.CRITICAL: "\U0001F6A8", Severity.WARNING: "⚠️", Severity.INFO: "ℹ️"}
        text = f"{icon[msg.severity]} {msg.title}\n\n{msg.body}"
        body = json.dumps({"chat_id": self.cfg.chat_id, "text": text[:4096],
                           "disable_notification": msg.severity < Severity.WARNING}).encode("utf-8")
        status = self.post(f"https://api.telegram.org/bot{self.token}/sendMessage", body,
                           {"Content-Type": "application/json"})
        if status >= 300:
            raise RuntimeError(f"Telegram answered HTTP {status}")


TOAST_SCRIPT = r"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$t = [Console]::In.ReadLine(); $b = [Console]::In.ReadToEnd()
$x = New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml('<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>')
$n = $x.GetElementsByTagName('text'); $n.Item(0).InnerText = $t; $n.Item(1).InnerText = $b
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($x))
"""


class DesktopNotifier(Notifier):
    """A normal Windows notification in the corner of the screen."""
    name = "desktop"

    def __init__(self, cfg: Config):
        self.min_severity = cfg.desktop.min_severity

    def send(self, msg: Message) -> None:
        # title and body go through stdin, so nothing in them can be run as code
        stdin = (msg.title.replace("\n", " ") + "\n" + msg.body[:600]).encode("utf-8")
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", "[Console]::InputEncoding=[Text.Encoding]::UTF8; " + TOAST_SCRIPT],
            input=stdin, capture_output=True, timeout=30, creationflags=0x08000000)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.decode("utf-8", "replace").strip()[:200] or "toast failed")


def build_notifiers(cfg: Config, post: HttpPost = http_post) -> tuple[list[Notifier], list[str]]:
    """Returns the notifiers that are ready, and a list of setup problems."""
    out, problems = [], []
    for enabled, make in ((cfg.ntfy.enabled, lambda: NtfyNotifier(cfg, post)),
                          (cfg.telegram.enabled, lambda: TelegramNotifier(cfg, post)),
                          (cfg.desktop.enabled, lambda: DesktopNotifier(cfg))):
        if not enabled:
            continue
        try:
            out.append(make())
        except ValueError as e:
            problems.append(str(e))
    return out, problems
