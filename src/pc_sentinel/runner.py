"""One monitoring cycle, and the loop that repeats it."""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from . import checks as checks_mod
from .config import Config
from .explain import explain
from .models import CheckError, Finding
from .notify import Notifier, build_message
from .state import State

log = logging.getLogger("pc_sentinel")


@dataclass
class CycleResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[CheckError] = field(default_factory=list)
    alerts: list[Finding] = field(default_factory=list)
    resolved: list[dict] = field(default_factory=list)
    sent_to: list[str] = field(default_factory=list)
    send_errors: list[str] = field(default_factory=list)


def run_checks(cfg: Config, last_event_scan: datetime | None, now: datetime,
               registry: dict[str, Callable] | None = None) -> tuple[list[Finding], list[CheckError]]:
    ctx = checks_mod.Context(cfg, last_event_scan, now)
    findings, errors = [], []
    for name, fn in (registry or checks_mod.ALL_CHECKS).items():
        if name in cfg.disabled_checks:
            continue
        try:
            findings.extend(fn(ctx))
        except Exception as e:  # one broken check must not stop the others
            errors.append(CheckError(name, f"{type(e).__name__}: {e}"))
            log.warning("check %s failed: %s", name, e)
    return findings, errors


def cycle(cfg: Config, state: State, notifiers: list[Notifier], *,
          registry: dict[str, Callable] | None = None, explainer=explain,
          now: datetime | None = None) -> CycleResult:
    now = now or datetime.now(timezone.utc)
    findings, errors = run_checks(cfg, state.last_event_scan, now, registry)
    res = CycleResult(findings=findings, errors=errors)
    failed = {e.check for e in errors}
    decision = state.decide(findings, sustain_cycles=cfg.sustain_cycles,
                            cooldown_minutes=cfg.cooldown_minutes, failed_checks=failed, now=now)
    res.alerts = decision.alerts
    res.resolved = decision.resolved if cfg.notify_resolved else []
    if "events" not in failed and "antivirus" not in failed:
        state.last_event_scan = now

    msg = build_message(res.alerts, res.resolved, explainer(res.alerts, cfg) if res.alerts else "")
    if msg:
        for n in notifiers:
            if not n.wants(msg, bool(res.alerts)):
                continue
            try:
                n.send(msg)
                res.sent_to.append(n.name)
            except Exception as e:
                res.send_errors.append(f"{n.name}: {e}")
                log.error("sending to %s failed: %s", n.name, e)
        log.info("%s | sent to %s", msg.title, ", ".join(res.sent_to) or "nobody")
    state.save()
    return res


def loop(cfg: Config, state: State, notifiers: list[Notifier], stop: Callable[[], bool] = lambda: False) -> None:
    log.info("PC Sentinel started: %d notifier(s), every %ss", len(notifiers), cfg.interval_seconds)
    while not stop():
        started = time.monotonic()
        try:
            r = cycle(cfg, state, notifiers)
            log.debug("cycle: %d findings, %d alerts, %d errors", len(r.findings), len(r.alerts), len(r.errors))
        except Exception:
            log.exception("cycle failed")
        time.sleep(max(5.0, cfg.interval_seconds - (time.monotonic() - started)))
