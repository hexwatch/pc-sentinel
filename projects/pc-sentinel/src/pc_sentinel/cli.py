"""Command line: pc-sentinel check | run | init | test-notify"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

from . import __version__
from .config import TEMPLATE, load, new_topic
from .models import Finding, Severity
from .notify import Message, build_notifiers
from .runner import cycle, loop, run_checks
from .state import State

DEFAULT_CONFIG = Path(os.environ.get("SENTINEL_CONFIG", "sentinel.toml"))


def _print_findings(findings: list[Finding]) -> None:
    if not findings:
        print("All clear. Nothing needs attention.")
        return
    for f in sorted(findings, key=lambda f: -f.severity):
        print(f"[{f.severity.label.upper():8}] {f.title}")
        if f.detail:
            print(f"           {f.detail}")
        if f.advice:
            print(f"           -> {f.advice}")


def cmd_check(args) -> int:
    cfg = load(args.config)
    findings, errors = run_checks(cfg, None, datetime.now(timezone.utc))
    if args.json:
        print(json.dumps({"findings": [f.to_dict() for f in findings],
                          "errors": [e.__dict__ for e in errors]}, indent=2))
    else:
        _print_findings(findings)
        for e in errors:
            print(f"(check '{e.check}' could not run: {e.message})")
    worst = max((f.severity for f in findings), default=None)
    return 0 if worst is None or worst == Severity.INFO else (2 if worst == Severity.CRITICAL else 1)


def _setup_logging(path: Path | None, verbose: bool) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(RotatingFileHandler(path, maxBytes=1_000_000, backupCount=3, encoding="utf-8"))
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO, handlers=handlers,
                        format="%(asctime)s %(levelname)s %(message)s")


def cmd_run(args) -> int:
    cfg = load(args.config)
    _setup_logging(cfg.log_path, args.verbose)
    notifiers, problems = build_notifiers(cfg)
    for p in problems:
        logging.getLogger("pc_sentinel").warning("notifier not ready: %s", p)
    state = State(cfg.state_path)
    if args.once:
        r = cycle(cfg, state, notifiers)
        print(f"{len(r.findings)} findings, {len(r.alerts)} alerts sent to {r.sent_to or 'nobody'}")
        for e in r.send_errors:
            print("send error:", e)
        return 0
    try:
        loop(cfg, state, notifiers)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_init(args) -> int:
    path: Path = args.config
    if path.exists() and not args.force:
        print(f"{path} already exists. Use --force to overwrite it.")
        return 1
    topic = new_topic()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(TEMPLATE.format(topic=topic), encoding="utf-8")
    print(f"Wrote {path}\n")
    print("To get alerts on your phone:")
    print("  1. Install the free 'ntfy' app (Android: Play Store or F-Droid; iPhone: App Store).")
    print(f"  2. Tap +, subscribe to the topic:  {topic}")
    print("  3. Run:  pc-sentinel test-notify")
    print("\nKeep the topic name private; anyone who knows it can read your alerts.")
    return 0


def cmd_test_notify(args) -> int:
    cfg = load(args.config)
    notifiers, problems = build_notifiers(cfg)
    for p in problems:
        print("not ready:", p)
    if not notifiers:
        print("No notifier is enabled. Run `pc-sentinel init` first.")
        return 1
    msg = Message(title="PC Sentinel test", body="If you can read this, alerts from this PC will reach you.",
                  severity=Severity.WARNING, tags=["white_check_mark"])
    failed = 0
    for n in notifiers:
        try:
            n.send(msg)
            print(f"{n.name}: sent")
        except Exception as e:
            failed += 1
            print(f"{n.name}: FAILED - {e}")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pc-sentinel",
                                description="Watches a Windows PC and tells your phone when something is wrong.")
    p.add_argument("--version", action="version", version=f"pc-sentinel {__version__}")
    p.add_argument("-c", "--config", type=Path, default=DEFAULT_CONFIG, help="settings file (default: sentinel.toml)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("check", help="run every check once and print what is wrong")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("run", help="keep watching and send alerts")
    s.add_argument("--once", action="store_true", help="one cycle, then exit")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(fn=cmd_run)

    s = sub.add_parser("init", help="write a settings file with a private ntfy topic")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("test-notify", help="send a test alert to every enabled channel")
    s.set_defaults(fn=cmd_test_notify)

    args = p.parse_args(argv)
    if sys.stdout and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        return args.fn(args)
    except ValueError as e:  # bad settings
        print(f"error: {e}", file=sys.stderr)
        return 3
