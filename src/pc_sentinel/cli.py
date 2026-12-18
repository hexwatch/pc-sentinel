"""Command line: pc-sentinel check | run | init | test-notify | install | uninstall | status"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

from . import __version__, autostart
from .config import TEMPLATE, load, new_topic
from .models import Finding, Severity
from .notify import Message, build_notifiers
from .runner import cycle, loop, run_checks
from .state import State

def default_config() -> Path:
    """SENTINEL_CONFIG, else ./sentinel.toml if it exists, else %LOCALAPPDATA%\\PC Sentinel\\sentinel.toml."""
    if os.environ.get("SENTINEL_CONFIG"):
        return Path(os.environ["SENTINEL_CONFIG"])
    local = Path("sentinel.toml")
    if local.exists():
        return local
    base = os.environ.get("LOCALAPPDATA")
    return Path(base) / "PC Sentinel" / "sentinel.toml" if base else local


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
    findings, errors, _ = run_checks(cfg, None, datetime.now(timezone.utc))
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
    # the background .exe has no console: sys.stderr is None there
    handlers: list[logging.Handler] = [logging.StreamHandler()] if sys.stderr else []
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
    print("  4. Run:  pc-sentinel install      (starts watching now and at every sign-in)")
    print("\nKeep the topic name private; anyone who knows it can read your alerts.")
    return 0


def cmd_install(args) -> int:
    if not args.config.exists():
        print(f"No settings file at {args.config}. Run `pc-sentinel init` first.")
        return 1
    load(args.config)  # refuse to install a broken settings file
    exe, run_args = autostart.install(args.config, start=not args.no_start)
    print(f"Installed: PC Sentinel now starts at sign-in{'' if args.no_start else ' and is running'}.")
    print(f"  {exe} {run_args}")
    print("Remove it with:  pc-sentinel uninstall")
    return 0


def cmd_uninstall(args) -> int:
    print("Removed." if autostart.uninstall() else "It wasn't installed.")
    return 0


def cmd_status(args) -> int:
    st = autostart.status()
    if not st:
        print("Not installed. Run `pc-sentinel install` to start it at sign-in.")
        return 1
    print(f"Installed, task state: {st['state']}\n  {st['exe']} {st['args']}")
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
    p.add_argument("-c", "--config", type=Path, default=None,
                   help=r"settings file (default: .\sentinel.toml if present, else %%LOCALAPPDATA%%\PC Sentinel)")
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

    s = sub.add_parser("install", help="start watching now and at every sign-in (no admin needed)")
    s.add_argument("--no-start", action="store_true", help="register only, don't start now")
    s.set_defaults(fn=cmd_install)

    s = sub.add_parser("uninstall", help="stop starting at sign-in")
    s.set_defaults(fn=cmd_uninstall)

    s = sub.add_parser("status", help="is it installed and running?")
    s.set_defaults(fn=cmd_status)

    args = p.parse_args(argv)
    if args.config is None:
        args.config = default_config()
    if sys.stdout and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        return args.fn(args)
    except ValueError as e:  # bad settings
        print(f"error: {e}", file=sys.stderr)
        return 3
