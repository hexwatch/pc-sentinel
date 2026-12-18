"""Decides which findings are worth a notification, and remembers what was sent.

Rules:
  * a sustained condition (high CPU, frozen app) must show up on
    `sustain_cycles` checks in a row before it alerts;
  * the same key is not alerted again within `cooldown_minutes`,
    unless it got worse (warning -> critical);
  * when an alerted condition disappears, a "resolved" notice goes out.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .models import CONDITION, Finding, Severity


@dataclass
class Decision:
    alerts: list[Finding]
    resolved: list[dict]      # {"key", "title"} of conditions that cleared


class State:
    def __init__(self, path: Path | None):
        self.path = path
        self.streak: dict[str, int] = {}
        self.streak_check: dict[str, str] = {}  # key -> check that produced it
        self.alerted: dict[str, dict] = {}     # key -> {"at", "severity", "title", "kind"}
        self.last_event_scan: datetime | None = None
        self._load()

    # ------------------------------------------------------------ persistence
    def _load(self) -> None:
        if not self.path or not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return  # a damaged state file only means a few repeated alerts
        self.streak = {k: int(v) for k, v in raw.get("streak", {}).items()}
        self.streak_check = dict(raw.get("streak_check", {}))
        self.alerted = raw.get("alerted", {})
        if raw.get("last_event_scan"):
            self.last_event_scan = datetime.fromisoformat(raw["last_event_scan"])

    def save(self) -> None:
        if not self.path:
            return
        data = {"streak": self.streak, "streak_check": self.streak_check, "alerted": self.alerted,
                "last_event_scan": self.last_event_scan.isoformat() if self.last_event_scan else None}
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
        os.replace(tmp, self.path)

    # ------------------------------------------------------------- decisions
    def decide(self, findings: list[Finding], *, sustain_cycles: int, cooldown_minutes: int,
               failed_checks: set[str] = frozenset(), ran_checks: set[str] | None = None,
               now: datetime | None = None) -> Decision:
        """`ran_checks`: the checks that ran this cycle. Problems found by a check
        that didn't run are left alone (not counted as cleared). None = all ran."""
        now = now or datetime.now(timezone.utc)
        cooldown = timedelta(minutes=cooldown_minutes)
        seen = {f.key for f in findings}
        ran = (lambda check: True) if ran_checks is None else (lambda check: check in ran_checks)

        # streaks: grow for what is present, reset for what is gone
        for f in findings:
            self.streak[f.key] = self.streak.get(f.key, 0) + 1
            self.streak_check[f.key] = f.check
        for key in list(self.streak):
            if key not in seen and ran(self.streak_check.get(key, "")):
                del self.streak[key]
                self.streak_check.pop(key, None)

        alerts = []
        for f in findings:
            if f.sustain and self.streak[f.key] < sustain_cycles:
                continue
            prev = self.alerted.get(f.key)
            if prev:
                at = datetime.fromisoformat(prev["at"])
                worse = f.severity > Severity.parse(prev["severity"])
                if now - at < cooldown and not worse:
                    continue
            alerts.append(f)
            self.alerted[f.key] = {"at": now.isoformat(), "severity": f.severity.label,
                                   "title": f.title, "kind": f.kind, "check": f.check}

        resolved = []
        for key, prev in list(self.alerted.items()):
            if key in seen or not ran(prev.get("check", "")):
                continue
            if prev.get("kind", CONDITION) != CONDITION:
                # events never "resolve"; forget them once the cooldown is over
                if now - datetime.fromisoformat(prev["at"]) >= cooldown:
                    del self.alerted[key]
                continue
            if prev.get("check") in failed_checks:
                continue  # the check broke this cycle; we don't know it's fixed
            if Severity.parse(prev["severity"]) >= Severity.WARNING:
                resolved.append({"key": key, "title": prev["title"]})  # nobody cares that an FYI went away
            del self.alerted[key]
        return Decision(alerts, resolved)
