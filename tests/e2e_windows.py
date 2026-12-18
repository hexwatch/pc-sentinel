"""End-to-end test on a real Windows machine (run by CI, not by unittest).

It stages a fake scam: a window owned by "AnyDesk.exe" and a "browser"
window titled like an online-banking page, both real processes (copies of
the Python interpreter running a tiny Tk window). Then it runs the real
pc-sentinel command and checks:

  1. `check --json` reports the scam as CRITICAL,
  2. `run --once` delivers that alert to a fresh ntfy topic, and the message
     read back from ntfy has priority 5 and intact Arabic text,
  3. `install` / `status` / `uninstall` really create and remove the task.

Usage:  python tests/e2e_windows.py [path-to-pc-sentinel-command]
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

CMD = sys.argv[1] if len(sys.argv) > 1 else "pc-sentinel"
WORK = Path(tempfile.mkdtemp(prefix="pcs-e2e-"))
FAILED = []


def say(msg):
    print(msg, flush=True)


def expect(cond, what):
    say(("  PASS  " if cond else "  FAIL  ") + what)
    if not cond:
        FAILED.append(what)


def pcs(*args, timeout=180):
    r = subprocess.run([CMD, "-c", str(WORK / "sentinel.toml"), *args],
                       capture_output=True, text=True, encoding="utf-8", timeout=timeout)
    return r.returncode, r.stdout, r.stderr


def fake_window(exe_name: str, title: str) -> subprocess.Popen:
    """A real process named exe_name showing a real window with this title."""
    base = Path(sys.executable).parent
    fake = base / exe_name                      # next to python3xx.dll so it can start
    shutil.copy2(sys.executable, fake)
    code = f"import tkinter as t; r=t.Tk(); r.title({title!r}); r.after(240000, r.destroy); r.mainloop()"
    return subprocess.Popen([str(fake), "-c", code])


def ntfy_poll(topic: str) -> list[dict]:
    with urllib.request.urlopen(f"https://ntfy.sh/{topic}/json?poll=1&since=10m", timeout=20) as r:
        return [json.loads(line) for line in r.read().decode("utf-8").splitlines() if line.strip()]


def main() -> int:
    topic = "pcs-e2e-" + secrets.token_hex(10)
    (WORK / "sentinel.toml").write_text(f"""
disabled_checks = ["events", "antivirus", "cpu", "memory", "disk", "reboot", "hung"]
[ntfy]
enabled = true
topic = "{topic}"
min_severity = "warning"
[desktop]
enabled = false
[scam]
popup = false
language = "both"
""", encoding="utf-8")

    say(f"command: {CMD}\nwork dir: {WORK}")
    code, out, err = pcs("--version")
    expect(code == 0 and "pc-sentinel" in out, f"--version works ({out.strip() or err.strip()})")

    say("\n[1] no remote tool open: quiet")
    code, out, _ = pcs("check", "--json")
    keys = [f["key"] for f in json.loads(out)["findings"]]
    expect(not any(k.startswith("scam:") for k in keys), f"no scam findings ({keys})")

    say("\n[2] stage the scam: AnyDesk + an online-banking page")
    procs = [fake_window("AnyDesk.exe", "AnyDesk"),
             fake_window("msedge.exe", "Al Rajhi Bank - Online Banking - Microsoft Edge")]
    try:
        time.sleep(6)
        code, out, err = pcs("check", "--json")
        data = json.loads(out)
        scam = [f for f in data["findings"] if f["key"] == "scam:remote+money"]
        expect(code == 2, f"exit code 2 (critical), got {code}")
        expect(len(scam) == 1, "scam:remote+money reported")
        if scam:
            expect(scam[0]["severity"] == "critical", "severity critical")
            expect("AnyDesk" in scam[0]["title"], "names AnyDesk")
            expect("احتمال احتيال" in scam[0]["title"], "Arabic title present")
            expect("Al Rajhi" in scam[0]["detail"], "names the bank page")

        say("\n[3] run --once delivers it to the phone channel (ntfy)")
        code, out, err = pcs("run", "--once")
        expect(code == 0 and "ntfy" in out, f"run --once sent to ntfy ({out.strip()} {err.strip()[-300:]})")
        msgs = []
        for _ in range(6):
            msgs = ntfy_poll(topic)
            if msgs:
                break
            time.sleep(3)
        expect(len(msgs) >= 1, f"message arrived on ntfy ({len(msgs)})")
        if msgs:
            m = msgs[-1]
            expect(m.get("priority") == 5, f"priority 5 (got {m.get('priority')})")
            expect("Possible scam" in m.get("title", ""), f"title: {m.get('title')}")
            expect("اتصل الآن" in m.get("message", ""), "Arabic advice intact in the message")

        say("\n[4] a second run within the cooldown stays quiet")
        code, out, _ = pcs("run", "--once")
        expect("0 alerts" in out, f"no repeat alert ({out.strip()})")
    finally:
        for p in procs:
            p.kill()
        for n in ("AnyDesk.exe", "msedge.exe"):
            for _ in range(10):
                try:
                    (Path(sys.executable).parent / n).unlink(missing_ok=True)
                    break
                except PermissionError:
                    time.sleep(0.5)

    say("\n[5] remote tool gone: the alarm clears")
    time.sleep(2)
    code, out, _ = pcs("run", "--once")
    expect("0 alerts" in out and "ntfy" in out, f"no alert after closing, clear notice sent ({out.strip()})")
    titles = []
    for _ in range(8):  # give ntfy a moment to make the new message visible
        titles = [m.get("title", "") for m in ntfy_poll(topic)]
        if any("cleared" in t for t in titles):
            break
        time.sleep(3)
    expect(any("cleared" in t for t in titles), f"'problem cleared' message arrived ({titles})")

    say("\n[6] install / status / uninstall")
    code, out, err = pcs("install", "--no-start")
    expect(code == 0 and "Installed" in out, f"install ({out.strip()} {err.strip()})")
    code, out, _ = pcs("status")
    expect(code == 0 and "Installed" in out and " run" in out, f"status shows the task ({out.strip()})")
    code, out, _ = pcs("uninstall")
    expect(code == 0 and "Removed" in out, f"uninstall ({out.strip()})")
    code, out, _ = pcs("status")
    expect(code == 1, "status says not installed afterwards")

    say("\n" + ("ALL PASSED" if not FAILED else f"{len(FAILED)} FAILED:\n  " + "\n  ".join(FAILED)))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
