# Changelog

## 0.2.0 — 2026-12-18

- **Remote-access scam alarm.** Warns when AnyDesk, TeamViewer, Quick Assist,
  UltraViewer, RustDesk, ScreenConnect or similar tools are in use. If a bank,
  payment, crypto or gift card page is open at the same time, it sends a
  critical alert and shows a full-screen warning on the PC. English and Arabic.
  Checks every 15 seconds.
- **Windows download.** `PC-Sentinel-0.2.0-windows-x64.zip` runs without
  Python. It's built and tested on GitHub's servers for every release.
- **`pc-sentinel install / uninstall / status`.** Starts at sign-in through a
  per-user scheduled task, with no admin rights. Replaces `install-task.ps1`.
- Settings now default to `%LOCALAPPDATA%\PC Sentinel\sentinel.toml`.
- ntfy alerts are sent as JSON, so Arabic and other non-Latin text arrives
  intact.
- A quick check no longer counts a problem from a slower check as "cleared".
- 46 unit tests, plus an end-to-end test on a real Windows machine for every
  push and every release.
## 0.1.0 — 2026-12-18

First release.

- Checks: antivirus (Defender status and detections, plus third-party
  antivirus through Windows Security Center), frozen apps, crashes and
  unexpected restarts, disk errors, WHEA hardware errors, disk space, memory,
  CPU, pending restart and uptime.
- Alerts to ntfy, Telegram and Windows desktop notifications, with
  severity-based phone priority.
- No spam: sustained-condition checks, cooldown per problem, escalation when
  something gets worse, one "cleared" message when it's fixed.
- Optional plain-language explanation from a local model (any
  OpenAI-compatible endpoint; Ollama by default). Thinking is switched off for
  reasoning models such as Qwen3, which otherwise return an empty answer.
  Tested with Qwen3.5-2B on llama.cpp: about 8 s per explanation on a laptop CPU.
- `pc-sentinel check | run | init | test-notify`, plus a script that starts it
  at sign-in without admin rights.
- Accepts settings files saved with a UTF-8 BOM, as Notepad and PowerShell 5
  write them.
- 32 unit tests; CI on Windows with Python 3.11-3.13.
