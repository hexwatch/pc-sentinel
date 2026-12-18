<p align="center"><img src="assets/logo.png" width="96" alt="PC Sentinel logo"></p>

<h1 align="center">PC Sentinel</h1>

<p align="center"><b>Your Windows PC tells your phone when something is wrong,<br>including when someone is using it to scam you.</b></p>

<p align="center">
<a href="https://github.com/hexwatch/pc-sentinel/actions/workflows/tests.yml"><img src="https://github.com/hexwatch/pc-sentinel/actions/workflows/tests.yml/badge.svg" alt="tests"></a>
<a href="https://github.com/hexwatch/pc-sentinel/releases/latest"><img src="https://img.shields.io/github/v/release/hexwatch/pc-sentinel?color=38e8b0" alt="release"></a>
<img src="https://img.shields.io/badge/Windows-10%20%7C%2011-0b111c" alt="Windows 10/11">
<img src="https://img.shields.io/badge/dependencies-none-38e8b0" alt="no dependencies">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-0b111c" alt="MIT"></a>
</p>

PC Sentinel runs quietly on a Windows PC. When something goes wrong (malware,
a frozen app, a dying or full disk, a crash, antivirus switched off) it sends
a push notification to your phone that says what happened and what to do,
in plain words.

It's built for the PC you aren't sitting at: your parents' laptop, your own
machine while you're out, or the office PC nobody looks after.

## The scam alarm

The most common way people lose money at a computer isn't a virus. It's a
phone call: *"This is Microsoft / your bank / the police, your account is
compromised."* The caller talks them into installing AnyDesk or TeamViewer,
takes over the screen, and opens online banking or a gift card shop.
Antivirus can't stop it, because every program involved is legitimate.

PC Sentinel watches for the pattern instead of a program:

| What it sees | What happens |
|---|---|
| A remote-control tool is in use (AnyDesk, TeamViewer, Quick Assist, UltraViewer, RustDesk, ScreenConnect and [more](src/pc_sentinel/scam.py)) | A warning goes to your phone |
| **...and a bank, payment, crypto or gift card page is open at the same time** | **A critical alert goes to your phone and a full-screen warning appears on the PC:** *"Hang up. Banks never ask for this."* |

<p align="center"><img src="assets/alert-scam.jpg" width="330" alt="A scam alarm alert as it arrives through ntfy"><br>
<sub>A real alert as it arrives (ntfy app). This one came from a staged test scenario, not a real scam.</sub></p>

- Checks every 15 seconds.
- Alerts and the on-screen warning are in **English and Arabic**.
- It knows common banks and payment services worldwide and in the Gulf, and
  you can add your own.
- If you use TeamViewer yourself, add it to `trusted_tools` and it stays
  quiet.

## Everything else it watches

| Check | Alerts when |
|---|---|
| Antivirus | Defender finds malware (critical if it was *not* removed), real-time protection is turned off, definitions are a week old, or no antivirus is active at all (third-party antivirus is read through Windows Security Center) |
| Frozen apps | A window has been "Not Responding" for several checks in a row |
| Crashes | Blue screens, unexpected restarts or power loss, services that crash, apps that hang or keep crashing |
| Disk health | Bad blocks, I/O retries, controller resets, file system corruption |
| Hardware | Fatal or repeated WHEA hardware errors (CPU, RAM, motherboard) |
| Disk space | Any fixed drive below 10% free (critical below 4% or 5 GB) |
| Memory / CPU | RAM above 90% or CPU pinned above 92% for several checks in a row, naming the programs responsible |
| Updates | Windows is waiting for a restart, or the PC hasn't restarted in weeks (shown, not pushed) |

```
> pc-sentinel check
[CRITICAL] Drive C: is almost full (2.0 GB free, 2%)
           -> Empty the Recycle Bin, run Disk Cleanup or Storage Sense, or move large files off this drive.
[WARNING ] Malware detected: SettingsModifier:Win32/PossibleHostsFileHijack (removed)
           Detected 2 times, last at 2026-12-16 17:45 UTC. Files: C:\Windows\System32\drivers\etc\hosts
           -> Defender dealt with it. If it keeps coming back, something on the PC keeps re-creating it.
[INFO    ] Windows is waiting for a restart to finish updates
```
<sub>Real output from the machine PC Sentinel was written on.</sub>

It doesn't spam you:

- Short spikes are ignored. CPU, memory and frozen-app alerts must last three
  checks in a row.
- The same problem isn't repeated for two hours unless it gets worse.
- When a problem clears, you get one "cleared" message.

## Where alerts go

- **Your phone, through [ntfy](https://ntfy.sh).** Free, no account, Android
  and iPhone. Critical alerts use the highest priority. You can self-host the
  server.
- **Your phone, through a Telegram bot.** Optional.
- **The PC's own screen.** A Windows notification, plus the full-screen
  warning for a scam in progress.

Optional: if you run a model locally with [Ollama](https://ollama.com),
llama.cpp or LM Studio, each alert gets a short plain-language explanation.
It talks to `127.0.0.1` by default, so nothing leaves the PC.

## Install

**Option 1: download (no Python needed).** Get `PC-Sentinel-…-windows-x64.zip`
from the [latest release](https://github.com/hexwatch/pc-sentinel/releases/latest),
unzip it anywhere, open a terminal in that folder and run:

```powershell
.\pc-sentinel init          # creates your settings and a private ntfy topic
.\pc-sentinel test-notify   # sends a test alert to your phone
.\pc-sentinel install       # starts watching now and at every sign-in
```

**Option 2: with Python 3.11+.**

```powershell
pip install git+https://github.com/hexwatch/pc-sentinel
pc-sentinel init
pc-sentinel test-notify
pc-sentinel install
```

On your phone, install the free **ntfy** app and subscribe to the topic that
`init` printed. That's it.

Other commands: `pc-sentinel check` (one-off health check), `status`,
`uninstall`, `run` (watch in the foreground).

> The download isn't code-signed yet, so Windows SmartScreen may say
> "unknown publisher". Each release lists the file's SHA-256, and the build
> runs from this repository's [release workflow](.github/workflows/release.yml)
> on GitHub's servers.

## Settings

`init` writes a commented `sentinel.toml` (in `%LOCALAPPDATA%\PC Sentinel`).
The useful parts:

```toml
interval_seconds = 120         # full health check
fast_interval_seconds = 15     # scam alarm
cooldown_minutes = 120         # don't repeat the same alert sooner than this

[ntfy]
topic = "pc-sentinel-..."      # random; keep it private
min_severity = "warning"       # or "critical" for emergencies only

[scam]
trusted_tools = []             # e.g. ["TeamViewer"] if you use it yourself
money_keywords = []            # your bank's name, if it isn't recognised
language = "both"              # "en", "ar" or "both"

[ai]
enabled = false
model = "qwen3:1.7b"
```

Tokens never go in the file. They're read from environment variables:
`SENTINEL_TELEGRAM_TOKEN`, `SENTINEL_NTFY_TOKEN` and `SENTINEL_AI_KEY`.

## Design choices

- **No admin rights, no driver, no service.** It reads what a normal user can
  read, which turns out to be most of what matters.
- **Read-only.** It never closes, blocks or deletes anything. It tells you,
  and you decide.
- **No dependencies.** Only Python's standard library and what Windows already
  has. Less to audit, less to break.
- **Tested on real Windows.** Every push runs the unit tests on Python
  3.11-3.13. It also runs an end-to-end test on a GitHub Windows machine that
  stages a fake scam (an "AnyDesk" window next to a banking page), checks that
  the alert really arrives through ntfy with the Arabic text intact, and
  installs and removes autostart. The same test runs against the built `.exe`
  before every release.

## Development

```powershell
git clone https://github.com/hexwatch/pc-sentinel
cd pc-sentinel
python -m unittest discover -s tests     # 46 unit tests
pip install -e .
```

Adding a check: write `check_x(ctx) -> list[Finding]`, register it in
`ALL_CHECKS` in `checks.py`, and test its decision logic with plain data.

## Roadmap

The full plan, with the reasoning behind each item, is in [IDEAS.md](IDEAS.md).

- [x] Remote-access scam alarm (0.2)
- [x] One-file download and autostart (0.2)
- [ ] Two-way phone control: reply `status`, `screenshot` or `lock` from
      Telegram, with a confirmation step for anything that changes the PC
- [ ] Download Guard: check each new file in Downloads before you open it
- [ ] Weekly health summary for a family member's PC
- [ ] `winget install pc-sentinel`

## Contributing

Bug reports are welcome, especially false alarms and problems PC Sentinel
should have caught but didn't. If your bank isn't recognised by the scam
alarm, open an issue or a pull request adding it to `MONEY_KEYWORDS`. See
[CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
