"""One monitoring cycle, and the loop that repeats it."""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from . import checks as checks_mod
from . import scam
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
    ran: set[str] = field(default_factory=set)
    popups: int = 0


def run_checks(cfg: Config, last_event_scan: datetime | None, now: datetime,
               registry: dict[str, Callable] | None = None,
               only: set[str] | None = None) -> tuple[list[Finding], list[CheckError], set[str]]:
    ctx = checks_mod.Context(cfg, last_event_scan, now)
    findings, errors, ran = [], [], set()
    for name, fn in (registry or checks_mod.ALL_CHECKS).items():
        if name in cfg.disabled_checks or (only is not None and name not in only):
            continue
        ran.add(name)
        try:
            findings.extend(fn(ctx))
        except Exception as e:  # one broken check must not stop the others
            errors.append(CheckError(name, f"{type(e).__name__}: {e}"))
            log.warning("check %s failed: %s", name, e)
    return findings, errors, ran


def cycle(cfg: Config, state: State, notifiers: list[Notifier], *,
          registry: dict[str, Callable] | None = None, only: set[str] | None = None,
          explainer=explain, popup=scam.show_popup, now: datetime | None = None) -> CycleResult:
    now = now or datetime.now(timezone.utc)
    findings, errors, ran = run_checks(cfg, state.last_event_scan, now, registry, only)
    res = CycleResult(findings=findings, errors=errors, ran=ran)
    failed = {e.check for e in errors}
    decision = state.decide(findings, sustain_cycles=cfg.sustain_cycles,
                            cooldown_minutes=cfg.cooldown_minutes, failed_checks=failed,
                            ran_checks=None if only is None else ran, now=now)
    res.alerts = decision.alerts
    res.resolved = decision.resolved if cfg.notify_resolved else []
    if {"events", "antivirus"} & ran and not {"events", "antivirus"} & failed:
        state.last_event_scan = now

    # the on-screen scam warning goes up first: it's the one that can stop a transfer
    if cfg.scam.popup:
        for f in res.alerts:
            if f.data.get("popup"):
                popup(f, cfg.scam.language)
                res.popups += 1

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
        log.info("%s | sent to %s", msg.title.splitlines()[0], ", ".join(res.sent_to) or "nobody")
    state.save()
    return res


def loop(cfg: Config, state: State, notifiers: list[Notifier], stop: Callable[[], bool] = lambda: False,
         clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> None:
    """Fast checks (the scam alarm) every fast_interval_seconds, the rest every interval_seconds."""
    log.info("PC Sentinel started: %d notifier(s), full checks every %ss, scam alarm every %ss",
             len(notifiers), cfg.interval_seconds, cfg.fast_interval_seconds)
    tick = max(5, min(cfg.fast_interval_seconds, cfg.interval_seconds))
    last_full = None
    while not stop():
        started = clock()
        full = last_full is None or started - last_full >= cfg.interval_seconds - 1
        try:
            r = cycle(cfg, state, notifiers, only=None if full else checks_mod.FAST_CHECKS)
            log.debug("%s cycle: %d findings, %d alerts, %d errors", "full" if full else "fast",
                      len(r.findings), len(r.alerts), len(r.errors))
        except Exception:
            log.exception("cycle failed")
        if full:
            last_full = started
        sleep(max(1.0, tick - (clock() - started)))
