# PC Sentinel

[![tests](https://github.com/hexwatch/pc-sentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/hexwatch/pc-sentinel/actions/workflows/tests.yml)
![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011-0b111c)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-0b111c)
![dependencies: none](https://img.shields.io/badge/dependencies-none-38e8b0)
[![License: MIT](https://img.shields.io/badge/license-MIT-0b111c)](LICENSE)

Your PC tells your phone when something is wrong.

PC Sentinel runs quietly on a Windows PC and checks it every couple of
minutes. When it finds a real problem, such as malware, a frozen app, a disk
that is failing or full, a crash or antivirus that got switched off, it sends
a push notification to your phone. Each one says what happened and what to do
about it, in plain words.

It's meant for the PC you aren't sitting at: your own machine while you're
out, a family member's laptop, or the office PC nobody looks after.

```
$ pc-sentinel check
[CRITICAL] Drive C: is almost full (2.0 GB free, 2%)
           C: has 2.0 GB free of 118 GB.
           -> Empty the Recycle Bin, run Disk Cleanup or Storage Sense, or move large
              files off this drive. Windows gets slow and updates fail when the system
              drive is nearly full.
[WARNING ] Malware detected: SettingsModifier:Win32/PossibleHostsFileHijack (removed)
           Detected 2 times, last at 2026-12-16 17:45 UTC. Files: C:\Windows\System32\drivers\etc\hosts
           -> Defender dealt with it. If it keeps coming back, something on the PC keeps
              re-creating it: check recently installed programs and run a full or offline scan.
[INFO    ] Windows is waiting for a restart to finish updates
```

That is real output from the machine it was written on.

## What it watches

| Check | Alerts when |
|---|---|
| Antivirus | Defender finds malware (critical if it was *not* removed), real-time protection is turned off, definitions are a week old, or no antivirus is active at all (works with third-party antivirus through Windows Security Center) |
| Frozen apps | A window has been "Not Responding" for several checks in a row |
| Crashes | Blue screens, unexpected restarts or power loss, services that crash, apps that hang or keep crashing |
| Disk health | Bad blocks, I/O retries, controller resets, file system corruption |
| Hardware | Fatal or repeated WHEA hardware errors (CPU, RAM, motherboard) |
| Disk space | Any fixed drive below 10% free (critical below 4% or 5 GB) |
| Memory / CPU | RAM above 90% or CPU pinned above 92% for several checks in a row, with the programs responsible |
| Updates | Windows is waiting for a restart, or the PC hasn't restarted in weeks (shown, not pushed) |

It doesn't spam you:

- Short spikes are ignored. CPU, memory and frozen-app alerts must last
  three checks in a row.
- The same problem isn't repeated for two hours unless it gets worse.
- When a problem clears, you get one "cleared" message.
- If a check itself fails, that's logged and nothing is reported as fixed
  when it might not be.

## Where alerts go

- **Phone, through [ntfy](https://ntfy.sh).** Free, no account, Android and
  iPhone. Critical alerts use ntfy's highest priority: long vibration bursts and
  a pop-over notification. You can self-host the server.
- **Phone, through a Telegram bot.** Optional.
- **Windows desktop notification.** Shown on the PC itself.

## Optional: plain-language explanations from a local AI

If you run a model on the same PC with [Ollama](https://ollama.com),
llama.cpp or LM Studio, PC Sentinel can add a short explanation to each alert
("The disk is nearly full because...; the safest next step is..."). It talks
to `127.0.0.1` by default, so your PC's details never leave the machine. If
the model is slow or offline, the alert goes out without the explanation.

## Install

Needs Windows 10 or 11 and Python 3.11 or newer. There are no other
dependencies; it only uses Python's standard library and what Windows already
has.

```powershell
pip install git+https://github.com/hexwatch/pc-sentinel

pc-sentinel init          # writes sentinel.toml with a private ntfy topic
pc-sentinel test-notify   # sends a test alert to your phone
pc-sentinel check         # one-off health check, prints the results
pc-sentinel run           # keep watching
```

To start it automatically when you sign in, run
`scripts\install-task.ps1 -Config <path to sentinel.toml>`. That creates a
scheduled task for your user only, with no admin rights needed. Remove it with
`-Remove`.

## Settings

`pc-sentinel init` writes a commented `sentinel.toml`. The useful parts:

```toml
interval_seconds = 120
sustain_cycles = 3          # how long CPU/RAM/frozen apps must last
cooldown_minutes = 120      # don't repeat the same alert sooner than this
disabled_checks = []        # disk, memory, cpu, hung, antivirus, events, reboot

[ntfy]
enabled = true
topic = "pc-sentinel-..."   # random; keep it private
min_severity = "warning"    # or "critical" for emergencies only

[ai]
enabled = false
endpoint = "http://127.0.0.1:11434/v1/chat/completions"
model = "qwen3:1.7b"
```

Tokens never go in the file. They're read from environment variables:
`SENTINEL_TELEGRAM_TOKEN`, `SENTINEL_NTFY_TOKEN` (for protected topics) and
`SENTINEL_AI_KEY`.

## Design choices

- **No admin rights, no driver, no service.** It reads what a normal user can
  read, which turns out to be most of what matters. CPU temperature needs a
  kernel driver, so it isn't included.
- **No dependencies.** Fewer things to audit and fewer things to break.
- **Read-only.** PC Sentinel never changes anything on the PC. It tells you
  what's wrong and suggests a fix, and you decide.
- **Every check is a small function that returns findings**, with the
  decision logic separated from Windows calls, so it can be tested anywhere.

## Development

```powershell
git clone https://github.com/hexwatch/pc-sentinel
cd pc-sentinel
python -m unittest discover -s tests     # 32 tests, run on every push
pip install -e .                          # then: pc-sentinel check
```

Adding a check: write a function `check_x(ctx) -> list[Finding]` in
`src/pc_sentinel/checks.py`, register it in `ALL_CHECKS`, and test its
`evaluate_*` part with plain data.

## Roadmap

The longer-term plan, with the reasoning behind each item, is in
[IDEAS.md](IDEAS.md).

- [ ] Remote-access scam alarm: warn the user and a family member when
      someone remote-controls the PC and opens a banking site
- [ ] Two-way phone control: reply `status`, `screenshot`, `lock` or
      `kill <app>` from Telegram, with a confirmation step for anything that
      changes the PC
- [ ] Download Guard: scan each new file in Downloads before you open it
- [ ] Weekly health summary for a family member's PC
- [ ] Alarm-style phone call for critical alerts (needs a paid telephony
      provider, so it will stay optional)
- [ ] Drive SMART health and wear level without admin rights, where Windows
      exposes it

## Contributing

Bug reports are welcome, especially false alarms and problems PC Sentinel
should have caught but didn't. See [CONTRIBUTING.md](CONTRIBUTING.md). For
security issues, see [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
